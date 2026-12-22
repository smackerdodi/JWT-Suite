package jwtsuite;

import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.ActionListener;
import java.io.ByteArrayOutputStream;
import java.io.Serializable;
import java.math.BigInteger;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.RSAPrivateCrtKeySpec;
import java.security.spec.RSAPrivateKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.swing.BorderFactory;
import javax.swing.DefaultListCellRenderer;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.event.ListSelectionEvent;
import javax.swing.event.ListSelectionListener;
import javax.swing.event.PopupMenuEvent;
import javax.swing.event.PopupMenuListener;
import javax.swing.table.DefaultTableModel;

import opensuite.core.ExtensionHooks.EditorTab;
import opensuite.core.ExtensionHooks.EditorTabFactory;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.SuiteContext;
import opensuite.core.ToolModule;

/**
 * JWT suite - an Open Suite extension, a port of PortSwigger's JWT Editor
 * for Burp Suite (https://github.com/portswigger/jwt-editor).
 *
 * What it adds:
 *   - a "jwt suite" tab holding the key ring: generate symmetric, RSA,
 *     EC (P-256) and Ed25519 keys, paste any key material into the details
 *     area, copy a key to the clipboard, delete keys. The ring is saved
 *     with the project through saveState/restoreState.
 *   - a "JSON Web Token" editor tab that appears for any request or
 *     response containing a JWT (in a header value, the URL query, or the
 *     body). It decodes the header, payload and signature, lets you edit
 *     header and payload as raw JSON, pick an algorithm (which rewrites the
 *     "alg" member), pick a key from the ring, and re-sign the token. The
 *     rewritten token goes back into the message when the changes are
 *     applied, exactly where the original one lived.
 *   - the JWT Editor's attacks: "alg none" (registered), HMAC key confusion
 *     (sign HS* with the RSA public key PEM), embedded JWK (self-signed key
 *     placed in the header), psychic signature (CVE-2022-21449: 64 zero
 *     bytes) and empty HMAC key (signed with a zero-length secret, which
 *     the JDK refuses to do, so it is computed by hand).
 *
 * The signing core supports none, HS256/384/512, RS256/384/512,
 * PS256/384/512 (RSASSA-PSS with a hash-length salt), ES256/384/512
 * (any curve the JDK knows, signatures converted to the JWS r||s form)
 * and EdDSA (Ed25519, which is raw already). Private keys are read from
 * PKCS#8 PEM, PKCS#1 RSA PEM or SEC1 EC PEM; public-key PEM material can
 * be pasted for the key-confusion attack.
 *
 * Contract (CONTRACT.md in the Open Suite repository): one public no-arg
 * opensuite.core.ToolModule class in a package outside opensuite, packaged
 * in its own jar with a META-INF/services/opensuite.core.ToolModule entry
 * naming it. The suite asks factories for items on its own threads;
 * anything that touches Swing runs on the event thread.
 *
 * Build (build.bat does the same):
 *   javac -cp <opensuite app jar> -d build src/jwtsuite/JwtSuite.java
 *   jar --create --file jwt-suite.jar -C build .
 */
public class JwtSuite implements ToolModule {

    /** The algorithms on offer, the way the JWT Editor lists them. */
    private static final String[] ALGORITHMS = {
            "none", "HS256", "HS384", "HS512",
            "RS256", "RS384", "RS512",
            "ES256", "ES384", "ES512",
            "PS256", "PS384", "PS512",
            "EdDSA"};

    private static final String NAME = "jwt suite";

    private SuiteContext ctx;

    /** The key ring, shared by the keys tab and every editor tab. */
    final KeyStore keys = new KeyStore();

    private final EditorTabFactory factory = (isRequest, editable) -> new JwtTab(editable);

    public JwtSuite() { }

    @Override public String name() { return NAME; }

    @Override public void init(SuiteContext ctx) {
        this.ctx = ctx;
        keys.attach(ctx);
        ctx.registerEditorTab(factory);
    }

    @Override public void shutdown() {
        if (ctx != null) ctx.unregisterEditorTab(factory);
    }

    /** The one tab the loader requires every extension to declare. */
    @Override public ToolModule.Tab[] tabs() {
        return new Tab[]{ new Tab(NAME, new KeysPanel(keys)) };
    }

    /** The key ring, one entry per line: name, algorithm, escaped material. */
    @Override public Serializable saveState() { return keys.encode(); }

    @Override public void restoreState(Serializable state) {
        if (state instanceof String text) keys.decode(text);
    }

    /** Package-private: the extension's own self-test reaches the ring through it. */
    KeyStore keyStore() { return keys; }

    private void alert(String message) {
        if (ctx != null) ctx.alert(NAME, message);
    }

    // ================= the key ring =================

    /** One key of the ring. The material is a symmetric secret or a PEM. */
    record KeyEntry(String name, String alg, String material) { }

    /** The key ring, with generation, persistence and a change listener. */
    static final class KeyStore {
        private SuiteContext ctx;
        private final List<KeyEntry> entries = new ArrayList<>();
        private final List<Runnable> listeners = new ArrayList<>();

        synchronized void attach(SuiteContext ctx) { this.ctx = ctx; }

        /** KeysPanel registers one; it lives as long as the tool does. */
        synchronized void addListener(Runnable listener) { listeners.add(listener); }

        synchronized List<KeyEntry> list() { return List.copyOf(entries); }

        synchronized int size() { return entries.size(); }

        synchronized KeyEntry get(int index) { return entries.get(index); }

        synchronized KeyEntry add(String name, String alg, String material) {
            KeyEntry entry = new KeyEntry(unique(name), alg, material);
            entries.add(entry);
            changed();
            return entry;
        }

        synchronized KeyEntry addSymmetric() {
            byte[] secret = new byte[32];
            new SecureRandom().nextBytes(secret);
            return add("sym", "HS256", b64url(secret));
        }

        synchronized KeyEntry addRsa() throws Exception {
            KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
            gen.initialize(2048);
            KeyPair pair = gen.generateKeyPair();
            return add("rsa", "RS256", pem("PRIVATE KEY", pair.getPrivate().getEncoded()));
        }

        synchronized KeyEntry addEc() throws Exception {
            KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
            gen.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair pair = gen.generateKeyPair();
            return add("ec", "ES256", pem("PRIVATE KEY", pair.getPrivate().getEncoded()));
        }

        synchronized KeyEntry addEd25519() throws Exception {
            KeyPairGenerator gen = KeyPairGenerator.getInstance("Ed25519");
            KeyPair pair = gen.generateKeyPair();
            return add("ed", "EdDSA", pem("PRIVATE KEY", pair.getPrivate().getEncoded()));
        }

        synchronized void remove(int index) {
            if (index >= 0 && index < entries.size()) {
                entries.remove(index);
                changed();
            }
        }

        /** Live edits from the material area: no listener storm, just a save mark. */
        synchronized void updateMaterial(int index, String material) {
            if (index < 0 || index >= entries.size()) return;
            KeyEntry entry = entries.get(index);
            entries.set(index, new KeyEntry(entry.name(), entry.alg(), material));
            if (ctx != null) ctx.touch();
        }

        void alert(String message) { if (ctx != null) ctx.alert(NAME, message); }

        private synchronized String unique(String base) {
            int n = 1;
            while (taken(base + "-" + n)) n++;
            return base + "-" + n;
        }

        private boolean taken(String name) {
            for (KeyEntry e : entries) if (e.name().equals(name)) return true;
            return false;
        }

        private void changed() {
            if (ctx != null) ctx.touch();
            for (Runnable l : List.copyOf(listeners)) l.run();
        }

        // ---- persistence: one entry per line, fields tab separated, escapes in each ----

        synchronized String encode() {
            StringBuilder out = new StringBuilder();
            for (KeyEntry e : entries) {
                if (out.length() > 0) out.append('\n');
                out.append(esc(e.name())).append('\t').append(esc(e.alg())).append('\t').append(esc(e.material()));
            }
            return out.toString();
        }

        synchronized void decode(String state) {
            entries.clear();
            for (String line : state.split("\n", -1)) {
                if (line.isBlank()) continue;
                String[] fields = line.split("\t", -1);
                if (fields.length != 3) continue;
                entries.add(new KeyEntry(unesc(fields[0]), unesc(fields[1]), unesc(fields[2])));
            }
            changed();
        }

        private static String esc(String s) {
            return s.replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t");
        }

        private static String unesc(String s) {
            StringBuilder out = new StringBuilder(s.length());
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                if (c == '\\' && i + 1 < s.length()) {
                    char n = s.charAt(++i);
                    out.append(switch (n) {
                        case 'n' -> '\n';
                        case 'r' -> '\r';
                        case 't' -> '\t';
                        case '\\' -> '\\';
                        default -> n;
                    });
                } else out.append(c);
            }
            return out.toString();
        }
    }

    // ================= the keys tab =================

    /** The "jwt suite" tab: the key table on top, the editable material below. */
    private static final class KeysPanel extends JPanel {
        private final KeyStore keys;
        private final DefaultTableModel model;
        private final JTable table;
        private final JTextArea material;
        private int selected = -1;
        private boolean loading;

        KeysPanel(KeyStore keys) {
            super(new BorderLayout(8, 8));
            this.keys = keys;
            setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

            model = new DefaultTableModel(new Object[]{"name", "algorithm", "key material"}, 0) {
                @Override public boolean isCellEditable(int row, int column) { return false; }
            };
            table = new JTable(model);
            table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
            table.putClientProperty("jwt.role", "keys-table");
            table.getSelectionModel().addListSelectionListener(new ListSelectionListener() {
                @Override public void valueChanged(ListSelectionEvent e) {
                    if (e.getValueIsAdjusting()) return;
                    selected = table.getSelectedRow();
                    showMaterial();
                }
            });

            material = new JTextArea();
            material.setFont(new Font("Monospaced", Font.PLAIN, 12));
            material.setLineWrap(true);
            material.setWrapStyleWord(true);
            material.putClientProperty("jwt.role", "keys-material");
            material.getDocument().addDocumentListener(new DocumentListener() {
                @Override public void insertUpdate(DocumentEvent e) { materialEdited(); }
                @Override public void removeUpdate(DocumentEvent e) { materialEdited(); }
                @Override public void changedUpdate(DocumentEvent e) { materialEdited(); }
            });

            JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
            bar.add(button("new symmetric key", "keys-new-sym", e -> select(keys.addSymmetric())));
            bar.add(button("new RSA key pair", "keys-new-rsa", e -> {
                try { select(keys.addRsa()); }
                catch (Exception ex) { keys.alert("Could not generate an RSA key pair: " + ex.getMessage()); }
            }));
            bar.add(button("new EC key pair", "keys-new-ec", e -> {
                try { select(keys.addEc()); }
                catch (Exception ex) { keys.alert("Could not generate an EC key pair: " + ex.getMessage()); }
            }));
            bar.add(button("new Ed25519 key pair", "keys-new-ed", e -> {
                try { select(keys.addEd25519()); }
                catch (Exception ex) { keys.alert("Could not generate an Ed25519 key pair: " + ex.getMessage()); }
            }));
            bar.add(button("new key (paste material)", "keys-new-blank", e -> select(keys.add("paste", "-", ""))));
            bar.add(button("delete", "keys-delete", e -> keys.remove(selected)));
            bar.add(button("copy to clipboard", "keys-copy", e -> copy()));

            JPanel materialPanel = new JPanel(new BorderLayout(4, 4));
            materialPanel.setBorder(BorderFactory.createEmptyBorder(8, 0, 0, 0));
            materialPanel.add(new JLabel("key material (edit it - a symmetric secret, or a PEM for RSA / EC / Ed25519)"),
                    BorderLayout.NORTH);
            materialPanel.add(new JScrollPane(material), BorderLayout.CENTER);

            JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(table), materialPanel);
            split.setResizeWeight(0.55);

            add(bar, BorderLayout.NORTH);
            add(split, BorderLayout.CENTER);

            keys.addListener(this::refresh);
            refresh();
        }

        private void copy() {
            if (selected < 0 || selected >= keys.size()) return;
            String text = keys.get(selected).material();
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(text), null);
            keys.alert("Copied " + keys.get(selected).name() + " to the clipboard.");
        }

        private void materialEdited() {
            if (loading || selected < 0 || selected >= keys.size()) return;
            keys.updateMaterial(selected, material.getText());
            model.setValueAt(preview(material.getText()), selected, 2);
        }

        private void showMaterial() {
            loading = true;
            material.setText(selected >= 0 && selected < keys.size() ? keys.get(selected).material() : "");
            material.setEditable(selected >= 0);
            loading = false;
        }

        /** Selects the given entry in the table after it was added. */
        private void select(KeyEntry entry) {
            if (entry == null) return;
            for (int i = 0; i < keys.size(); i++) {
                if (keys.get(i).name().equals(entry.name())) {
                    table.setRowSelectionInterval(i, i);
                    return;
                }
            }
        }

        private void refresh() {
            if (!SwingUtilities.isEventDispatchThread()) {
                SwingUtilities.invokeLater(this::refresh);
                return;
            }
            String keep = selected >= 0 && selected < keys.size() ? keys.get(selected).name() : null;
            loading = true;
            model.setRowCount(0);
            for (KeyEntry e : keys.list()) model.addRow(new Object[]{e.name(), e.alg(), preview(e.material())});
            selected = -1;
            if (keep != null) {
                for (int i = 0; i < keys.size(); i++) {
                    if (keys.get(i).name().equals(keep)) { selected = i; break; }
                }
            }
            if (selected >= 0) table.setRowSelectionInterval(selected, selected);
            loading = false;
            showMaterial();
        }

        private static String preview(String material) {
            String one = material.replaceAll("\r?\n", " ");
            return one.length() > 48 ? one.substring(0, 48) + "..." : one;
        }
    }

    // ================= the editor tab =================

    /**
     * The "JSON Web Token" tab of a message editor. The token is decoded
     * into three editable fields; Sign re-signs what the fields say, and
     * edited() splices the re-signed token back into the message.
     */
    private final class JwtTab implements EditorTab {
        private final boolean editable;
        private HttpMessage message;
        private boolean loading;
        private boolean dirty;

        private final JComboBox<String> algCombo;
        private final JComboBox<KeyEntry> keyCombo;
        private final JTextArea headerArea;
        private final JTextArea payloadArea;
        private final JTextField sigField;
        private final JButton signButton, noneButton, confusionButton, jwkButton, psychicButton, emptyKeyButton;
        private final JPanel panel;

        JwtTab(boolean editable) {
            this.editable = editable;
            Font mono = new Font("Monospaced", Font.PLAIN, 12);

            headerArea = textArea(mono);
            headerArea.putClientProperty("jwt.role", "header");
            payloadArea = textArea(mono);
            payloadArea.putClientProperty("jwt.role", "payload");
            sigField = new JTextField(46);
            sigField.setFont(mono);
            sigField.putClientProperty("jwt.role", "sig");

            DocumentListener mark = new DocumentListener() {
                @Override public void insertUpdate(DocumentEvent e) { if (!loading) dirty = true; }
                @Override public void removeUpdate(DocumentEvent e) { if (!loading) dirty = true; }
                @Override public void changedUpdate(DocumentEvent e) { if (!loading) dirty = true; }
            };
            headerArea.getDocument().addDocumentListener(mark);
            payloadArea.getDocument().addDocumentListener(mark);
            sigField.getDocument().addDocumentListener(mark);

            algCombo = new JComboBox<>(ALGORITHMS);
            algCombo.putClientProperty("jwt.role", "alg");
            algCombo.addActionListener(e -> {
                if (loading) return;
                String alg = (String) algCombo.getSelectedItem();
                if (alg != null) headerArea.setText(setMember(headerArea.getText(), "alg", "\"" + alg + "\""));
            });

            keyCombo = new JComboBox<>();
            keyCombo.putClientProperty("jwt.role", "key");
            keyCombo.setRenderer(new DefaultListCellRenderer() {
                @Override public Component getListCellRendererComponent(JList<?> list, Object value,
                        int index, boolean isSelected, boolean cellHasFocus) {
                    Component c = super.getListCellRendererComponent(list, value, index, isSelected, cellHasFocus);
                    if (value instanceof KeyEntry e) setText(e.name() + " (" + e.alg() + ")");
                    return c;
                }
            });
            // The ring can change while this tab lives, so the list is filled lazily, each time it opens.
            keyCombo.addPopupMenuListener(new PopupMenuListener() {
                @Override public void popupMenuWillBecomeVisible(PopupMenuEvent e) {
                    refreshKeys(getAlg(headerArea.getText()));
                }
                @Override public void popupMenuWillBecomeInvisible(PopupMenuEvent e) { }
                @Override public void popupMenuCanceled(PopupMenuEvent e) { }
            });

            signButton = button("Sign", "sign", e -> sign());
            noneButton = button("Attack: alg none", "attack-none", e -> attackNone());
            confusionButton = button("Attack: key confusion", "attack-confusion", e -> attackKeyConfusion());
            jwkButton = button("Attack: embedded JWK", "attack-jwk", e -> attackEmbeddedJwk());
            psychicButton = button("Attack: psychic signature", "attack-psychic", e -> attackPsychic());
            emptyKeyButton = button("Attack: empty HMAC key", "attack-empty", e -> attackEmptyKey());

            JPanel row1 = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
            row1.add(new JLabel("algorithm"));
            row1.add(algCombo);
            row1.add(new JLabel("key"));
            row1.add(keyCombo);
            row1.add(signButton);

            JPanel row2 = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
            row2.add(noneButton);
            row2.add(confusionButton);
            row2.add(jwkButton);
            row2.add(psychicButton);
            row2.add(emptyKeyButton);

            JPanel toolbar = new JPanel(new BorderLayout());
            toolbar.add(row1, BorderLayout.NORTH);
            toolbar.add(row2, BorderLayout.CENTER);

            JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
                    titled("JWT header", headerArea), titled("JWT payload", payloadArea));
            split.setResizeWeight(0.5);

            JPanel sigBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
            sigBar.add(new JLabel("signature"));
            sigBar.add(sigField);

            panel = new JPanel(new BorderLayout(4, 4));
            panel.setBorder(BorderFactory.createEmptyBorder(6, 6, 6, 6));
            panel.add(toolbar, BorderLayout.NORTH);
            panel.add(split, BorderLayout.CENTER);
            panel.add(sigBar, BorderLayout.SOUTH);
        }

        @Override public String caption() { return "JSON Web Token"; }

        @Override public JComponent component() { return panel; }

        @Override public boolean enabledFor(HttpService svc, HttpMessage msg) {
            return locate(msg) != null;
        }

        @Override public void setMessage(HttpService svc, HttpMessage msg) {
            message = msg;
            loading = true;
            dirty = false;
            JwtLocation loc = locate(msg);
            if (loc == null) {
                headerArea.setText("");
                payloadArea.setText("");
                sigField.setText("");
                setControls(false);
                loading = false;
                return;
            }
            String[] seg = loc.token().split("\\.", -1);
            headerArea.setText(utf8(unb64url(seg[0])));
            payloadArea.setText(seg.length > 1 ? utf8(unb64url(seg[1])) : "");
            sigField.setText(seg.length > 2 ? b64url(unb64url(seg[2])) : "");
            selectAlg(getAlg(headerArea.getText()));
            refreshKeys(getAlg(headerArea.getText()));
            setControls(true);
            loading = false;
        }

        /** Splices the rebuilt token back into a copy of the base message. */
        @Override public HttpMessage edited() {
            if (message == null || !dirty || !editable) return null;
            JwtLocation loc = locate(message);
            if (loc == null) return null;
            String token = signingInput() + "." + sigField.getText().trim();
            try {
                HttpMessage out = message.copy();
                if (loc.where() >= 0) {
                    String line = message.headerLines().get(loc.where());
                    int colon = line.indexOf(':');
                    String value = line.substring(colon + 1);
                    String rebuilt = value.substring(0, Math.min(loc.start(), value.length())) + token
                            + value.substring(Math.min(loc.end(), value.length()));
                    // setHeader joins as "name: value", so hand it the value without its leading blank.
                    out.setHeader(line.substring(0, colon).strip(), rebuilt.stripLeading());
                } else if (loc.where() == -2) {
                    String target = message.requestTarget();
                    out.setRequestTarget(target.substring(0, Math.min(loc.start(), target.length())) + token
                            + target.substring(Math.min(loc.end(), target.length())));
                } else {
                    String body = message.bodyText();
                    String rebuilt = body.substring(0, Math.min(loc.start(), body.length())) + token
                            + body.substring(Math.min(loc.end(), body.length()));
                    out.setBody(rebuilt.getBytes(charsetOf(message)));
                    if (out.hasHeader("Content-Length")) out.updateContentLength();
                }
                return out;
            } catch (Exception ex) {
                alert("Could not rewrite the token: " + ex.getMessage());
                return null;
            }
        }

        // ---- the work ----

        /** What gets signed and re-emitted: base64url of exactly what the two areas say. */
        private String signingInput() {
            return b64url(utf8(headerArea.getText().strip())) + "." + b64url(utf8(payloadArea.getText().strip()));
        }

        /** Signs the header.payload text with the key from the ring, using the header's own alg. */
        private void sign() {
            String alg = getAlg(headerArea.getText());
            if (alg == null || alg.isBlank()) {
                alert("The JWT header has no \"alg\" member - pick an algorithm first.");
                return;
            }
            try {
                String sig;
                if (alg.equalsIgnoreCase("none")) sig = "";
                else {
                    KeyEntry key = selectedKey();
                    if (key == null) {
                        alert("No key selected - create one in the jwt suite tab.");
                        return;
                    }
                    sig = b64url(signBytes(alg, utf8(signingInput()), key.material()));
                }
                sigField.setText(sig);
                dirty = true;
            } catch (Exception ex) {
                alert("Sign failed: " + ex.getMessage());
            }
        }

        private void attackNone() {
            setAlgCombo("none");
            sigField.setText("");
            dirty = true;
        }

        private void attackKeyConfusion() {
            KeyEntry key = selectedKey();
            if (key == null) {
                alert("No key selected - create an RSA key pair in the jwt suite tab.");
                return;
            }
            try {
                String publicPem = publicPemOf(key.material());
                String current = getAlg(headerArea.getText());
                String target = current != null && current.regionMatches(true, 0, "RS", 0, 2)
                        || current != null && current.regionMatches(true, 0, "PS", 0, 2)
                                ? "HS" + current.substring(2) : "HS256";
                setAlgCombo(target);
                sigField.setText(b64url(hmac(target, utf8(signingInput()), utf8(publicPem))));
                dirty = true;
            } catch (Exception ex) {
                alert("Key confusion failed: " + ex.getMessage());
            }
        }

        private void attackEmbeddedJwk() {
            KeyEntry key = selectedKey();
            if (key == null) {
                alert("No key selected - create an RSA key pair in the jwt suite tab.");
                return;
            }
            try {
                String jwk = rsaPublicJwk(key.material());
                String current = getAlg(headerArea.getText());
                if (current == null || !(current.regionMatches(true, 0, "RS", 0, 2) || current.regionMatches(true, 0, "PS", 0, 2))) {
                    setAlgCombo("RS256");
                }
                headerArea.setText(setMember(headerArea.getText(), "jwk", jwk));
                sigField.setText(b64url(signBytes(getAlg(headerArea.getText()), utf8(signingInput()), key.material())));
                dirty = true;
            } catch (Exception ex) {
                alert("Embedded JWK failed: " + ex.getMessage());
            }
        }

        private void attackPsychic() {
            // CVE-2022-21449: Java 15 to 18 accepted ECDSA signatures with r=0 and s=0.
            sigField.setText(b64url(new byte[64]));
            dirty = true;
            alert("Psychic signature planted - it pairs with ES256 against vulnerable Java builds.");
        }

        private void attackEmptyKey() {
            String current = getAlg(headerArea.getText());
            String target = current != null && current.regionMatches(true, 0, "HS", 0, 2) ? current : "HS256";
            setAlgCombo(target);
            try {
                byte[] sig = hmacManual(target, utf8(signingInput()));
                sigField.setText(b64url(sig));
                dirty = true;
            } catch (Exception ex) {
                alert("Empty HMAC key failed: " + ex.getMessage());
            }
        }

        // ---- plumbing ----

        /** Sets the combo and rewrites the header, whichever way the combo takes. */
        private void setAlgCombo(String alg) {
            if (alg.equals(algCombo.getSelectedItem())) {
                headerArea.setText(setMember(headerArea.getText(), "alg", "\"" + alg + "\""));
            } else {
                algCombo.setSelectedItem(alg);   // the combo's own listener rewrites the header
            }
        }

        private void selectAlg(String alg) {
            if (alg == null || alg.isBlank()) return;
            for (int i = 0; i < algCombo.getItemCount(); i++) {
                if (algCombo.getItemAt(i).equalsIgnoreCase(alg)) {
                    algCombo.setSelectedIndex(i);
                    return;
                }
            }
            algCombo.addItem(alg);
            algCombo.setSelectedItem(alg);
        }

        /** Fills the key list, keeping the current key, else one matching the token's alg, else the first. */
        private void refreshKeys(String preferredAlg) {
            KeyEntry keep = selectedKey();
            keyCombo.removeAllItems();
            for (KeyEntry e : keys.list()) keyCombo.addItem(e);
            KeyEntry pick = null;
            if (keep != null) {
                for (int i = 0; i < keyCombo.getItemCount(); i++) {
                    if (keyCombo.getItemAt(i).name().equals(keep.name())) { pick = keyCombo.getItemAt(i); break; }
                }
            }
            if (pick == null && preferredAlg != null) {
                for (int i = 0; i < keyCombo.getItemCount(); i++) {
                    if (keyCombo.getItemAt(i).alg().equalsIgnoreCase(preferredAlg)) { pick = keyCombo.getItemAt(i); break; }
                }
            }
            if (pick == null && keyCombo.getItemCount() > 0) pick = keyCombo.getItemAt(0);
            if (pick != null) keyCombo.setSelectedItem(pick);
        }

        private KeyEntry selectedKey() {
            Object sel = keyCombo.getSelectedItem();
            return sel instanceof KeyEntry e ? e : null;
        }

        private void setControls(boolean on) {
            boolean en = on && editable;
            headerArea.setEditable(en);
            payloadArea.setEditable(en);
            sigField.setEditable(en);
            algCombo.setEnabled(en);
            keyCombo.setEnabled(en);
            for (JButton b : new JButton[]{signButton, noneButton, confusionButton, jwkButton, psychicButton, emptyKeyButton}) {
                b.setEnabled(en);
            }
        }
    }

    // ================= JWT locating =================

    /**
     * Where a JWT was found. {@code where} is a header line index, -2 for
     * the request target, -1 for the body; start/end are offsets into that
     * value, the target, or the body text.
     */
    record JwtLocation(int where, int start, int end, String token) { }

    /** Compact JWS: two or three base64url segments separated by dots, empty signature allowed. */
    private static final Pattern JWT_RE = Pattern.compile("[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{2,}(?:\\.[A-Za-z0-9_-]*)?");

    /** The first JWT of a message: header values, then the request target, then the body. */
    static JwtLocation locate(HttpMessage message) {
        if (message == null) return null;
        List<String> lines = message.headerLines();
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            int colon = line.indexOf(':');
            if (colon < 0) continue;
            JwtLocation found = firstJwt(line.substring(colon + 1));
            if (found != null) return new JwtLocation(i, found.start(), found.end(), found.token());
        }
        if (message.isRequest()) {
            JwtLocation found = firstJwt(message.requestTarget());
            if (found != null) return new JwtLocation(-2, found.start(), found.end(), found.token());
        }
        JwtLocation found = firstJwt(message.bodyText());
        if (found != null) return new JwtLocation(-1, found.start(), found.end(), found.token());
        return null;
    }

    private static JwtLocation firstJwt(String text) {
        if (text == null || text.isEmpty()) return null;
        Matcher m = JWT_RE.matcher(text);
        while (m.find()) {
            if (isJwt(m.group())) return new JwtLocation(0, m.start(), m.end(), m.group());
        }
        return null;
    }

    /** True when the first segment decodes to a JSON object - the JWT Editor's own test. */
    static boolean isJwt(String token) {
        try {
            int dot = token.indexOf('.');
            String header = utf8(unb64url(token.substring(0, dot))).strip();
            return header.startsWith("{") && header.endsWith("}");
        } catch (Exception e) {
            return false;
        }
    }

    // ================= header JSON members =================

    private static final Pattern ALG_QUOTED = Pattern.compile("\"alg\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern ALG_BARE = Pattern.compile("\"alg\"\\s*:\\s*([A-Za-z0-9_-]+)");

    /** The header's "alg" value, quoted or bare, or null when there is none. */
    static String getAlg(String headerJson) {
        Matcher m = ALG_QUOTED.matcher(headerJson);
        if (m.find()) return m.group(1);
        m = ALG_BARE.matcher(headerJson);
        if (m.find()) return m.group(1);
        return null;
    }

    /**
     * Replaces a JSON member's value, or inserts the member after the
     * opening brace when the header has none. Everything else is left
     * byte for byte as it is.
     */
    static String setMember(String json, String name, String valueJson) {
        Matcher m = Pattern.compile(
                "([\"'])" + Pattern.quote(name) + "\\1(\\s*:\\s*)(\"[^\"]*\"|\\{[^{}]*\\}|[A-Za-z0-9_.+-]+)")
                .matcher(json);
        if (m.find()) {
            return json.substring(0, m.start(3)) + valueJson + json.substring(m.end(3));
        }
        int brace = json.indexOf('{');
        if (brace < 0) return json;
        String rest = json.substring(brace + 1);
        String member = "\"" + name + "\":" + valueJson;
        String stripped = rest.strip();
        if (stripped.isEmpty() || stripped.equals("}")) {
            return json.substring(0, brace + 1) + member + "}";
        }
        return json.substring(0, brace + 1) + member + "," + rest;
    }

    // ================= signing =================

    /**
     * Signs the given input with the algorithm and key material:
     * none, HS256/384/512, RS256/384/512, PS256/384/512 (RSASSA-PSS with a
     * hash-length salt), ES256/384/512 (any curve the JDK knows, converted
     * to the JWS r||s form) or EdDSA (Ed25519, raw as RFC 8032 defines it).
     */
    static byte[] signBytes(String alg, byte[] signingInput, String material) throws Exception {
        String a = alg == null ? "" : alg.strip();
        if (a.equalsIgnoreCase("none")) return new byte[0];
        if (a.equalsIgnoreCase("EdDSA") || a.equalsIgnoreCase("Ed25519")) {
            Signature s = Signature.getInstance("Ed25519");
            s.initSign(parsePrivateEd(material));
            s.update(signingInput);
            return s.sign();
        }
        if (a.length() < 5) throw new IllegalArgumentException("Unsupported algorithm: " + a);
        String family = a.substring(0, 2).toUpperCase(Locale.ROOT);
        String digits = a.substring(2);
        int bits;
        try {
            bits = Integer.parseInt(digits);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Unsupported algorithm: " + a);
        }
        if (bits != 256 && bits != 384 && bits != 512) throw new IllegalArgumentException("Unsupported algorithm: " + a);
        switch (family) {
            case "HS":
                return hmac(a, signingInput, utf8(material));
            case "RS": {
                Signature s = Signature.getInstance("SHA" + digits + "withRSA");
                s.initSign(parsePrivateRsa(material));
                s.update(signingInput);
                return s.sign();
            }
            case "PS": {
                Signature s = Signature.getInstance("RSASSA-PSS");
                s.setParameter(pssSpec(bits));
                s.initSign(parsePrivateRsa(material));
                s.update(signingInput);
                return s.sign();
            }
            case "ES": {
                PrivateKey key = parsePrivateEc(material);
                Signature s = Signature.getInstance("SHA" + digits + "withECDSA");
                s.initSign(key);
                s.update(signingInput);
                return derToRaw(s.sign(), ((ECPrivateKey) key).getParams().getOrder());
            }
            default:
                throw new IllegalArgumentException("Unsupported algorithm: " + a);
        }
    }

    /** HMAC of the HS family; the JDK does it for every key but the empty one. */
    static byte[] hmac(String alg, byte[] input, byte[] secret) throws Exception {
        String name = "HmacSHA" + alg.substring(2);
        Mac mac = Mac.getInstance(name);
        mac.init(new SecretKeySpec(secret, name));
        return mac.doFinal(input);
    }

    /**
     * HMAC by hand - the JDK's SecretKeySpec refuses a zero-length key, so
     * the "empty HMAC key" attack is computed here. The self-test checks
     * this against the JDK's Mac for ordinary keys before trusting it.
     */
    static byte[] hmacManual(String alg, byte[] input) throws Exception {
        int bits;
        try {
            bits = Integer.parseInt(alg.substring(2));
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Unsupported algorithm: " + alg);
        }
        String sha = switch (bits) {
            case 384 -> "SHA-384";
            case 512 -> "SHA-512";
            default -> "SHA-256";
        };
        int block = bits == 256 ? 64 : 128;
        byte[] key = new byte[block];
        byte[] ipad = new byte[block];
        byte[] opad = new byte[block];
        for (int i = 0; i < block; i++) {
            ipad[i] = (byte) (key[i] ^ 0x36);
            opad[i] = (byte) (key[i] ^ 0x5c);
        }
        MessageDigest md = MessageDigest.getInstance(sha);
        md.update(ipad);
        md.update(input);
        byte[] inner = md.digest();
        md.reset();
        md.update(opad);
        md.update(inner);
        return md.digest();
    }

    /** RSASSA-PSS exactly the way JWS wants it: salt as long as the hash. */
    private static PSSParameterSpec pssSpec(int bits) {
        return switch (bits) {
            case 384 -> new PSSParameterSpec("SHA-384", "MGF1", MGF1ParameterSpec.SHA384, 48, 1);
            case 512 -> new PSSParameterSpec("SHA-512", "MGF1", MGF1ParameterSpec.SHA512, 64, 1);
            default -> new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1);
        };
    }

    /** The DER ECDSA signature the JDK makes, as the r||s concatenation JWS wants. */
    private static byte[] derToRaw(byte[] der, BigInteger order) throws Exception {
        int size = (order.bitLength() + 7) / 8;
        DerReader seq = new DerReader(der).sequence();
        byte[] out = new byte[2 * size];
        fixed(out, 0, size, seq.integer());
        fixed(out, size, size, seq.integer());
        return out;
    }

    /** A positive integer right-aligned in a field of the curve's size. */
    private static void fixed(byte[] out, int off, int size, BigInteger v) throws Exception {
        byte[] b = v.toByteArray();
        int start = b.length > size && b[0] == 0 ? 1 : 0;
        if (b.length - start > size) throw new Exception("ECDSA part longer than the field");
        System.arraycopy(b, start, out, off + size - (b.length - start), b.length - start);
    }

    // ================= key material =================

    /** Wraps DER bytes in the PEM the name says, 64 characters to a line. */
    static String pem(String banner, byte[] der) {
        String b64 = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.UTF_8)).encodeToString(der);
        return "-----BEGIN " + banner + "-----\n" + b64 + "\n-----END " + banner + "-----\n";
    }

    /**
     * The DER bytes of a PEM's first section - only the lines between the
     * BEGIN and END markers, so the banner words never join the base64.
     * A material without markers is taken as bare base64.
     */
    static byte[] pemBody(String material) throws Exception {
        String text = material == null ? "" : material.strip();
        byte[] der;
        if (!text.startsWith("-----BEGIN")) {
            der = decodeBase64(text.replaceAll("\\s+", ""));
        } else {
            StringBuilder body = new StringBuilder();
            boolean inBody = false;
            for (String line : material.split("\r?\n")) {
                String t = line.strip();
                if (t.startsWith("-----BEGIN")) {
                    inBody = true;
                    continue;
                }
                if (t.startsWith("-----END")) break;      // the first section only
                if (inBody) body.append(t);
            }
            der = decodeBase64(body.toString());
        }
        if (der.length < 8) throw new Exception("the key material does not look like a key");
        return der;
    }

    private static byte[] decodeBase64(String b64) throws Exception {
        if (b64.isEmpty()) throw new Exception("the key material is empty");
        try {
            return Base64.getMimeDecoder().decode(b64);
        } catch (IllegalArgumentException e) {
            throw new Exception("the key material is not valid base64");
        }
    }

    /**
     * An RSA private key from PKCS#8 or PKCS#1 PEM. PKCS#1 keys keep their
     * CRT fields when present, so the public part can still be derived.
     */
    static PrivateKey parsePrivateRsa(String material) throws Exception {
        byte[] der = pemBody(material);
        try {
            return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
        } catch (Exception pkcs8) {
            try {
                DerReader seq = new DerReader(der).sequence();
                seq.integer();                                   // version
                BigInteger n = seq.integer(), e = seq.integer(), d = seq.integer();
                if (seq.hasMore()) {                             // PKCS#1 with all nine fields
                    BigInteger p = seq.integer(), q = seq.integer();
                    BigInteger dp = seq.integer(), dq = seq.integer(), qinv = seq.integer();
                    return KeyFactory.getInstance("RSA").generatePrivate(
                            new RSAPrivateCrtKeySpec(n, e, d, p, q, dp, dq, qinv));
                }
                return KeyFactory.getInstance("RSA").generatePrivate(new RSAPrivateKeySpec(n, d));
            } catch (Exception der2) {
                throw new Exception("not a valid RSA private key (expected a PKCS#8 or PKCS#1 PEM)");
            }
        }
    }

    /**
     * An EC private key from PKCS#8 or SEC1 PEM. A SEC1 key is wrapped into
     * PKCS#8 with its named curve OID and handed to the JDK, which knows
     * every curve - no hand-built curve parameters anywhere.
     */
    static PrivateKey parsePrivateEc(String material) throws Exception {
        byte[] der = pemBody(material);
        try {
            return KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(der));
        } catch (Exception pkcs8) {
            try {
                DerReader seq = new DerReader(der).sequence();
                seq.integer();                                   // version
                seq.octetString();                               // the private key bytes
                String curve = null;
                if (seq.hasMore() && seq.peek() == 0xA0) {        // [0] the named curve OID
                    seq.readTag();
                    DerReader params = new DerReader(seq.take(seq.readLength()));
                    if (params.hasMore() && params.peek() == 0x06) curve = params.oid();
                }
                if (curve == null) {
                    throw new IllegalArgumentException(
                            "EC key without a named curve - save it as PKCS#8 (\"-----BEGIN PRIVATE KEY-----\")");
                }
                byte[] algorithm = DerWriter.seq(DerWriter.oid("1.2.840.10045.2.1"), DerWriter.oid(curve));
                byte[] wrapped = DerWriter.seq(DerWriter.integer(0), algorithm, DerWriter.octet(der));
                return KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(wrapped));
            } catch (IllegalArgumentException e) {
                throw e;
            } catch (Exception der2) {
                throw new Exception("not a valid EC private key (expected a PKCS#8 or SEC1 PEM)");
            }
        }
    }

    /** An Ed25519 private key from PKCS#8 PEM. */
    static PrivateKey parsePrivateEd(String material) throws Exception {
        return KeyFactory.getInstance("Ed25519").generatePrivate(new PKCS8EncodedKeySpec(pemBody(material)));
    }

    /**
     * The public PEM the key-confusion attack signs with: a pasted public
     * key as it is, or the public half of a private RSA key pair.
     */
    static String publicPemOf(String material) throws Exception {
        if (material.contains("PUBLIC KEY")) return material.strip();
        PrivateKey key = parsePrivateRsa(material);
        if (key instanceof RSAPrivateCrtKey crt) {
            PublicKey pub = KeyFactory.getInstance("RSA").generatePublic(
                    new RSAPublicKeySpec(crt.getModulus(), crt.getPublicExponent()));
            return pem("PUBLIC KEY", pub.getEncoded());
        }
        throw new Exception("key confusion needs an RSA key: a generated key pair, or a pasted RSA public key PEM");
    }

    /** The public RSA key as the "jwk" member the embedded-JWK attack writes into the header. */
    static String rsaPublicJwk(String material) throws Exception {
        PrivateKey key = parsePrivateRsa(material);
        if (!(key instanceof RSAPrivateCrtKey crt)) {
            throw new Exception("embedded JWK needs an RSA key pair to sign with");
        }
        return "{\"kty\":\"RSA\",\"n\":" + jsonQuote(b64url(minimal(crt.getModulus())))
                + ",\"e\":" + jsonQuote(b64url(minimal(crt.getPublicExponent()))) + "}";
    }

    /** The shortest big-endian bytes of a positive integer, as JWK wants. */
    private static byte[] minimal(BigInteger v) {
        byte[] b = v.toByteArray();
        int off = 0;
        while (off < b.length - 1 && b[off] == 0) off++;
        return Arrays.copyOfRange(b, off, b.length);
    }

    private static String jsonQuote(String s) {
        return '"' + s.replace("\\", "\\\\").replace("\"", "\\\"") + '"';
    }

    // ================= DER =================

    /** Reads DER one TLV at a time; a SEQUENCE yields a reader over its content. */
    static final class DerReader {
        private final byte[] d;
        private int p;

        DerReader(byte[] d) { this.d = d; }

        int peek() { if (p >= d.length) throw new IllegalStateException("DER truncated"); return d[p] & 0xff; }

        int readTag() { int t = peek(); p++; return t; }

        int readLength() {
            int b = readByte();
            if ((b & 0x80) == 0) return b;
            int n = b & 0x7f;
            if (n == 0 || n > 4) throw new IllegalStateException("bad DER length");
            int len = 0;
            for (int i = 0; i < n; i++) len = (len << 8) | readByte();
            return len;
        }

        private int readByte() { if (p >= d.length) throw new IllegalStateException("DER truncated"); return d[p++] & 0xff; }

        DerReader sequence() {
            if (readTag() != 0x30) throw new IllegalStateException("expected a DER SEQUENCE");
            return new DerReader(take(readLength()));
        }

        BigInteger integer() {
            if (readTag() != 0x02) throw new IllegalStateException("expected a DER INTEGER");
            return new BigInteger(1, take(readLength()));
        }

        byte[] octetString() {
            if (readTag() != 0x04) throw new IllegalStateException("expected a DER OCTET STRING");
            return take(readLength());
        }

        String oid() {
            if (readTag() != 0x06) throw new IllegalStateException("expected a DER OID");
            return oidStr(take(readLength()));
        }

        byte[] take(int len) {
            if (len < 0 || p + len > d.length) throw new IllegalStateException("DER truncated");
            byte[] out = Arrays.copyOfRange(d, p, p + len);
            p += len;
            return out;
        }

        boolean hasMore() { return p < d.length; }

        private static String oidStr(byte[] b) {
            if (b.length == 0) throw new IllegalStateException("empty OID");
            StringBuilder out = new StringBuilder();
            int first = b[0] & 0xff;
            if (first < 40) out.append("0.").append(first);
            else if (first < 80) out.append("1.").append(first - 40);
            else out.append("2.").append(first - 80);
            long v = 0;
            for (int i = 1; i < b.length; i++) {
                int c = b[i] & 0xff;
                v = (v << 7) | (c & 0x7f);
                if ((c & 0x80) == 0) {
                    out.append('.').append(v);
                    v = 0;
                }
            }
            return out.toString();
        }
    }

    /** Writes the few TLVs the SEC1-to-PKCS#8 wrap needs. */
    static final class DerWriter {
        static byte[] tlv(int tag, byte[] content) {
            int n = content.length;
            byte[] head;
            if (n < 0x80) {
                head = new byte[]{(byte) tag, (byte) n};
            } else {
                int count = 0;
                int t = n;
                while (t != 0) { count++; t >>>= 8; }
                head = new byte[2 + count];
                head[0] = (byte) tag;
                head[1] = (byte) (0x80 | count);
                for (int i = 0; i < count; i++) head[2 + i] = (byte) (n >>> (8 * (count - 1 - i)));
            }
            byte[] out = new byte[head.length + n];
            System.arraycopy(head, 0, out, 0, head.length);
            System.arraycopy(content, 0, out, head.length, n);
            return out;
        }

        static byte[] seq(byte[]... parts) {
            int total = 0;
            for (byte[] p : parts) total += p.length;
            byte[] content = new byte[total];
            int off = 0;
            for (byte[] p : parts) {
                System.arraycopy(p, 0, content, off, p.length);
                off += p.length;
            }
            return tlv(0x30, content);
        }

        static byte[] integer(BigInteger v) { return tlv(0x02, v.toByteArray()); }

        static byte[] integer(int v) { return integer(BigInteger.valueOf(v)); }

        static byte[] octet(byte[] b) { return tlv(0x04, b); }

        static byte[] oid(String dotted) {
            String[] arcs = dotted.split("\\.");
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            long a0 = Long.parseLong(arcs[0]), a1 = Long.parseLong(arcs[1]);
            out.write((int) (a0 < 2 ? 40 * a0 + a1 : 80 + a1));
            for (int i = 2; i < arcs.length; i++) {
                long v = Long.parseLong(arcs[i]);
                int count = 1;
                long t = v >>> 7;
                while (t != 0) { count++; t >>>= 7; }
                byte[] part = new byte[count];
                for (int k = count - 1; k >= 0; k--) {
                    part[k] = (byte) (v & 0x7f);
                    v >>>= 7;
                }
                for (int k = 0; k < count; k++) out.write(k == count - 1 ? part[k] : part[k] | 0x80);
            }
            return tlv(0x06, out.toByteArray());
        }
    }

    // ================= small helpers =================

    /** Encode bytes as base64url without padding, the JWS way. */
    static String b64url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /** Decode base64url, with or without padding. */
    static byte[] unb64url(String s) {
        String t = s;
        switch (t.length() % 4) {
            case 2 -> t += "==";
            case 3 -> t += "=";
        }
        return Base64.getUrlDecoder().decode(t);
    }

    static String utf8(byte[] bytes) { return new String(bytes, StandardCharsets.UTF_8); }

    static byte[] utf8(String s) { return s.getBytes(StandardCharsets.UTF_8); }

    /** The message's own charset for the body rewrite, so untouched bytes stay untouched. */
    private static Charset charsetOf(HttpMessage message) {
        try {
            String name = message.charsetName();
            return name == null || name.isBlank() ? StandardCharsets.UTF_8 : Charset.forName(name);
        } catch (Exception e) {
            return StandardCharsets.UTF_8;
        }
    }

    private static JTextArea textArea(Font font) {
        JTextArea area = new JTextArea();
        area.setFont(font);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        return area;
    }

    private static JComponent titled(String title, JTextArea area) {
        JPanel p = new JPanel(new BorderLayout(4, 4));
        p.setBorder(BorderFactory.createEmptyBorder(4, 4, 4, 4));
        p.add(new JLabel(title), BorderLayout.NORTH);
        p.add(new JScrollPane(area), BorderLayout.CENTER);
        return p;
    }

    private static JButton button(String label, String role, ActionListener action) {
        JButton b = new JButton(label);
        b.addActionListener(action);
        b.putClientProperty("jwt.role", role);
        return b;
    }
}
