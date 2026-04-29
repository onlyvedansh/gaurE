// CyberSecuritySuite.java
import java.awt.*;
import java.io.*;
import java.util.*;
import javax.swing.*;
import javax.swing.plaf.basic.*;
import javax.swing.table.*;

public class CyberSecuritySuite extends JFrame {
    private static final long serialVersionUID = 1L;

    // ── Theme colours ────────────────────────────────────────────────────────
    static final Color BG_DARK      = new Color(10,  12,  20);
    static final Color BG_PANEL     = new Color(16,  20,  35);
    static final Color BG_CARD      = new Color(22,  28,  48);
    static final Color ACCENT_CYAN  = new Color(0,  210, 200);
    static final Color ACCENT_BLUE  = new Color(30, 130, 255);
    static final Color ACCENT_RED   = new Color(255,  60,  80);
    static final Color ACCENT_GREEN = new Color(0,  230, 130);
    static final Color ACCENT_AMBER = new Color(255, 180,  30);
    static final Color TEXT_PRIMARY = new Color(220, 230, 255);
    static final Color TEXT_MUTED   = new Color(100, 120, 160);
    static final Color BORDER_COLOR = new Color(35,  45,  80);

    private JTabbedPane tabbedPane;
    private String osType;
    private boolean nmapInstalled;
    private javax.swing.Timer clockTimer;
    private final Map<String, Process> runningProcesses = new HashMap<>();

    private static final String VT_API_KEY = "344a64bf1f9eb9a734e32beaff7596314aa7bfd22dae6fb27108130dd2c997d4";

    public CyberSecuritySuite() {
        setTitle("SecureSuite - Advanced Protection Platform");
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setSize(1280, 860);
        setMinimumSize(new Dimension(1024, 700));
        setLocationRelativeTo(null);
        getContentPane().setBackground(BG_DARK);

        if (!runSetup()) { System.exit(0); }

        applyGlobalTheme();
        initializeUI();
        setVisible(true);
    }

    // ── Global LAF tweaks ────────────────────────────────────────────────────
    private void applyGlobalTheme() {
        UIManager.put("TabbedPane.background",         BG_DARK);
        UIManager.put("TabbedPane.foreground",         TEXT_PRIMARY);
        UIManager.put("TabbedPane.selected",           BG_CARD);
        UIManager.put("TabbedPane.selectedForeground", ACCENT_CYAN);
        UIManager.put("TabbedPane.contentAreaColor",   BG_PANEL);
        UIManager.put("TabbedPane.tabAreaBackground",  BG_DARK);
        UIManager.put("TabbedPane.focus",              ACCENT_CYAN);
        UIManager.put("TabbedPane.tabInsets",          new Insets(14, 20, 14, 20));
        UIManager.put("Panel.background",              BG_PANEL);
        UIManager.put("ScrollPane.background",         BG_CARD);
        UIManager.put("Viewport.background",           BG_CARD);
        UIManager.put("TextArea.background",           BG_CARD);
        UIManager.put("TextArea.foreground",           TEXT_PRIMARY);
        UIManager.put("TextArea.caretForeground",      ACCENT_CYAN);
        UIManager.put("TextField.background",          BG_CARD);
        UIManager.put("TextField.foreground",          TEXT_PRIMARY);
        UIManager.put("TextField.caretForeground",     ACCENT_CYAN);
        UIManager.put("TextField.border",
                BorderFactory.createCompoundBorder(
                        BorderFactory.createLineBorder(BORDER_COLOR, 1),
                        BorderFactory.createEmptyBorder(4, 8, 4, 8)));
        UIManager.put("ComboBox.background",           BG_CARD);
        UIManager.put("ComboBox.foreground",           TEXT_PRIMARY);
        UIManager.put("ComboBox.selectionBackground",  ACCENT_BLUE);
        UIManager.put("List.background",               BG_CARD);
        UIManager.put("List.foreground",               TEXT_PRIMARY);
        UIManager.put("Table.background",              BG_CARD);
        UIManager.put("Table.foreground",              TEXT_PRIMARY);
        UIManager.put("Table.gridColor",               BORDER_COLOR);
        UIManager.put("TableHeader.background",        BG_PANEL);
        UIManager.put("TableHeader.foreground",        ACCENT_CYAN);
        UIManager.put("OptionPane.background",         BG_PANEL);
        UIManager.put("OptionPane.messageForeground",  TEXT_PRIMARY);
    }

    // ── Shared widget factory helpers ────────────────────────────────────────
    static JButton cyberButton(String text, Color accent) {
        JButton btn = new JButton(text) {
            @Override protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                if (getModel().isPressed()) {
                    g2.setColor(accent.darker());
                } else if (getModel().isRollover()) {
                    g2.setColor(accent.darker().darker());
                } else {
                    g2.setColor(new Color(accent.getRed(), accent.getGreen(), accent.getBlue(), 30));
                }
                g2.fillRoundRect(0, 0, getWidth(), getHeight(), 8, 8);
                g2.setColor(accent);
                g2.setStroke(new BasicStroke(1.5f));
                g2.drawRoundRect(0, 0, getWidth()-1, getHeight()-1, 8, 8);
                g2.setColor(TEXT_PRIMARY);
                g2.setFont(getFont());
                FontMetrics fm = g2.getFontMetrics();
                int x = (getWidth()  - fm.stringWidth(getText())) / 2;
                int y = (getHeight() + fm.getAscent() - fm.getDescent()) / 2;
                g2.drawString(getText(), x, y);
                g2.dispose();
            }
        };
        btn.setFont(new Font("Courier New", Font.BOLD, 12));
        btn.setOpaque(false);
        btn.setContentAreaFilled(false);
        btn.setBorderPainted(false);
        btn.setFocusPainted(false);
        btn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        btn.setPreferredSize(new Dimension(Math.max(120, text.length() * 8 + 24), 34));
        return btn;
    }

    static JTextArea consoleArea() {
        JTextArea ta = new JTextArea();
        ta.setBackground(new Color(8, 10, 18));
        ta.setForeground(ACCENT_CYAN);
        ta.setCaretColor(ACCENT_CYAN);
        ta.setFont(new Font("Courier New", Font.PLAIN, 12));
        ta.setEditable(false);
        ta.setBorder(BorderFactory.createEmptyBorder(8, 10, 8, 10));
        return ta;
    }

    static JScrollPane darkScroll(JTextArea ta) {
        JScrollPane sp = new JScrollPane(ta);
        sp.setBackground(new Color(8, 10, 18));
        sp.getViewport().setBackground(new Color(8, 10, 18));
        sp.setBorder(BorderFactory.createLineBorder(BORDER_COLOR, 1));
        sp.getVerticalScrollBar().setUI(new BasicScrollBarUI() {
            @Override protected void configureScrollBarColors() {
                thumbColor = ACCENT_BLUE;
                trackColor = BG_DARK;
            }
        });
        return sp;
    }

    /** Titled card panel with neon border glow */
    static JPanel cardPanel(String title, Color accentColor) {
        JPanel p = new JPanel(new BorderLayout(8, 8));
        p.setBackground(BG_CARD);
        p.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(accentColor, 1),
                BorderFactory.createEmptyBorder(10, 12, 10, 12)));
        if (title != null && !title.isEmpty()) {
            JLabel lbl = new JLabel("  " + title);
            lbl.setFont(new Font("Courier New", Font.BOLD, 12));
            lbl.setForeground(accentColor);
            lbl.setBorder(BorderFactory.createEmptyBorder(0, 0, 6, 0));
            p.add(lbl, BorderLayout.NORTH);
        }
        return p;
    }

    // ── Setup ────────────────────────────────────────────────────────────────
    private boolean runSetup() {
        SetupWizard wizard = new SetupWizard(this);
        wizard.setVisible(true);
        osType       = wizard.getOsType();
        nmapInstalled = wizard.isNmapInstalled();
        return wizard.isCompleted();
    }

    // ── Main UI ──────────────────────────────────────────────────────────────
    private void initializeUI() {
        setLayout(new BorderLayout());
        add(createHeaderPanel(), BorderLayout.NORTH);

        tabbedPane = new JTabbedPane(JTabbedPane.LEFT);
        tabbedPane.setBackground(BG_DARK);
        tabbedPane.setForeground(TEXT_PRIMARY);
        tabbedPane.setFont(new Font("Courier New", Font.BOLD, 12));
        tabbedPane.setTabLayoutPolicy(JTabbedPane.SCROLL_TAB_LAYOUT);

        addTab("  Network Scanner  ",  createNetworkScannerPanel());
        addTab("  Virus Scanner  ",    createVirusScannerPanel());
        addTab("  Process Monitor  ",  createProcessMonitorPanel());
        addTab("  URL Scanner  ",      createURLScannerPanel());
        addTab("  Hardware Monitor  ", createHardwareMonitorPanel());
        addTab("  Honeypot  ",         createHoneypotPanel());
        addTab("  Network Tracker  ",  createNetworkTrackerPanel());
        addTab("  Logs & Reports  ",   createLogsPanel());

        add(tabbedPane, BorderLayout.CENTER);
        add(createStatusPanel(), BorderLayout.SOUTH);
    }

    private void addTab(String name, JPanel panel) {
        panel.setBackground(BG_PANEL);
        tabbedPane.addTab(name, panel);
        int idx = tabbedPane.getTabCount() - 1;
        // Custom tab label for consistent padding and colour
        JLabel lbl = new JLabel(name.trim()) {
            @Override public Dimension getPreferredSize() {
                Dimension d = super.getPreferredSize();
                // fixed height so all tabs are equally tall and cover the sidebar
                d.height = Math.max(d.height, 46);
                d.width  = Math.max(d.width,  160);
                return d;
            }
        };
        lbl.setFont(new Font("Courier New", Font.BOLD, 12));
        lbl.setForeground(TEXT_MUTED);
        lbl.setHorizontalAlignment(SwingConstants.LEFT);
        lbl.setBorder(BorderFactory.createEmptyBorder(0, 14, 0, 14));
        tabbedPane.setTabComponentAt(idx, lbl);
        // Highlight selected tab label in change listener (installed once)
        if (idx == 0) {
            lbl.setForeground(ACCENT_CYAN);
            tabbedPane.addChangeListener(e -> {
                for (int i = 0; i < tabbedPane.getTabCount(); i++) {
                    Component c = tabbedPane.getTabComponentAt(i);
                    if (c instanceof JLabel) {
                        ((JLabel) c).setForeground(i == tabbedPane.getSelectedIndex() ? ACCENT_CYAN : TEXT_MUTED);
                    }
                }
            });
        }
    }

    // ── Header ───────────────────────────────────────────────────────────────
    private JPanel createHeaderPanel() {
        JPanel panel = new JPanel(new BorderLayout()) {
            @Override protected void paintComponent(Graphics g) {
                super.paintComponent(g);
                Graphics2D g2 = (Graphics2D) g;
                GradientPaint gp = new GradientPaint(0, 0, new Color(10, 14, 28), getWidth(), 0, new Color(18, 22, 45));
                g2.setPaint(gp);
                g2.fillRect(0, 0, getWidth(), getHeight());
                // scanline effect
                g2.setColor(new Color(255, 255, 255, 4));
                for (int y = 0; y < getHeight(); y += 3) {
                    g2.drawLine(0, y, getWidth(), y);
                }
                // bottom accent line
                g2.setColor(ACCENT_CYAN);
                g2.setStroke(new BasicStroke(1.5f));
                g2.drawLine(0, getHeight()-1, getWidth(), getHeight()-1);
            }
        };
        panel.setOpaque(false);
        panel.setBorder(BorderFactory.createEmptyBorder(14, 20, 14, 20));

        // Left: logo + subtitle
        JPanel left = new JPanel(new GridLayout(2, 1));
        left.setOpaque(false);

        JLabel title = new JLabel("SECURE SUITE");
        title.setFont(new Font("Courier New", Font.BOLD, 28));
        title.setForeground(ACCENT_CYAN);

        JLabel sub = new JLabel("Advanced Cybersecurity & Monitoring Platform v1.0");
        sub.setFont(new Font("Courier New", Font.PLAIN, 11));
        sub.setForeground(TEXT_MUTED);

        left.add(title);
        left.add(sub);

        // Right: OS + Nmap badges
        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 0));
        right.setOpaque(false);

        right.add(badge("OS: " + osType, ACCENT_BLUE));
        right.add(badge(nmapInstalled ? "NMAP READY" : "NMAP MISSING", nmapInstalled ? ACCENT_GREEN : ACCENT_RED));

        panel.add(left,  BorderLayout.WEST);
        panel.add(right, BorderLayout.EAST);
        return panel;
    }

    private JLabel badge(String text, Color color) {
        JLabel lbl = new JLabel(text) {
            @Override protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setColor(new Color(color.getRed(), color.getGreen(), color.getBlue(), 25));
                g2.fillRoundRect(0, 0, getWidth(), getHeight(), 6, 6);
                g2.setColor(color);
                g2.setStroke(new BasicStroke(1f));
                g2.drawRoundRect(0, 0, getWidth()-1, getHeight()-1, 6, 6);
                g2.dispose();
                super.paintComponent(g);
            }
        };
        lbl.setFont(new Font("Courier New", Font.BOLD, 11));
        lbl.setForeground(color);
        lbl.setBorder(BorderFactory.createEmptyBorder(4, 10, 4, 10));
        lbl.setOpaque(false);
        return lbl;
    }

    // ── Network Scanner ──────────────────────────────────────────────────────
    private JPanel createNetworkScannerPanel() {
        JPanel panel = new JPanel(new BorderLayout(10, 10));
        panel.setBorder(BorderFactory.createEmptyBorder(14, 14, 14, 14));

        // Controls
        JPanel ctrlRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 4));
        ctrlRow.setOpaque(false);

        JTextField targetField = new JTextField("192.168.1.0/24", 18);
        JComboBox<String> scanType = new JComboBox<>(new String[]{
            "Quick Scan","Full Port Scan","OS Detection","Service Version",
            "Stealth Scan","UDP Scan","Aggressive Scan","Script Scan",
            "Firewall Detection","Vulnerability Scan"
        });
        scanType.setBackground(BG_CARD); scanType.setForeground(TEXT_PRIMARY);

        JButton startBtn = cyberButton("Start Scan",  ACCENT_CYAN);
        JButton stopBtn  = cyberButton("Stop Scan",   ACCENT_RED);

        ctrlRow.add(label("Target:")); ctrlRow.add(targetField);
        ctrlRow.add(label("Type:"));   ctrlRow.add(scanType);
        ctrlRow.add(startBtn);         ctrlRow.add(stopBtn);

        // Options
        JPanel optRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 14, 2));
        optRow.setBackground(BG_CARD);
        optRow.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER_COLOR),
                BorderFactory.createEmptyBorder(6, 10, 6, 10)));

        JCheckBox decoy  = darkCheck("Decoy IPs");
        JCheckBox frag   = darkCheck("Packet Frag");
        JCheckBox rand   = darkCheck("Randomize");
        JCheckBox timing = darkCheck("Slow Timing");
        JTextField timingField = new JTextField("T2", 3);

        optRow.add(label("Options:"));
        optRow.add(decoy); optRow.add(frag); optRow.add(rand); optRow.add(timing);
        optRow.add(label("Timing:")); optRow.add(timingField);

        JPanel topPanel = new JPanel(new BorderLayout(0, 6));
        topPanel.setOpaque(false);
        topPanel.add(ctrlRow, BorderLayout.NORTH);
        topPanel.add(optRow, BorderLayout.SOUTH);

        JTextArea results = consoleArea();
        results.setText("[ SecureSuite Network Scanner Ready ]\n> Enter a target and click Start Scan\n");

        panel.add(topPanel, BorderLayout.NORTH);
        panel.add(darkScroll(results), BorderLayout.CENTER);

        startBtn.addActionListener(e -> {
            String opts = buildNmapOptions((String)scanType.getSelectedItem(),
                    decoy.isSelected(), frag.isSelected(), rand.isSelected(),
                    timing.isSelected() ? timingField.getText() : "");
            results.setText("[>] Scanning " + targetField.getText() + " ...\n");
            executePythonScript("network_scanner.py",
                    new String[]{targetField.getText(), (String)scanType.getSelectedItem(), opts, osType},
                    results);
        });
        stopBtn.addActionListener(e -> {
            Process p = runningProcesses.get("network_scanner.py");
            if (p != null && p.isAlive()) { p.destroy(); results.append("\n[!] Scan stopped.\n"); }
        });

        return panel;
    }

    // ── Virus Scanner ────────────────────────────────────────────────────────
    private JPanel createVirusScannerPanel() {
        JPanel panel = new JPanel(new GridLayout(2, 1, 10, 10));
        panel.setBorder(BorderFactory.createEmptyBorder(14, 14, 14, 14));

        // File scan
        JPanel fileCard = cardPanel("FILE SCANNER", ACCENT_CYAN);
        JTextField filePath = new JTextField(28);
        JButton browse  = cyberButton("Browse",    ACCENT_BLUE);
        JButton scanFile = cyberButton("Scan File",   ACCENT_CYAN);
        JTextArea fileOut = consoleArea();

        JPanel fileCtrl = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        fileCtrl.setOpaque(false);
        fileCtrl.add(label("File:")); fileCtrl.add(filePath);
        fileCtrl.add(browse); fileCtrl.add(scanFile);
        fileCard.add(fileCtrl, BorderLayout.CENTER);
        fileCard.add(darkScroll(fileOut), BorderLayout.SOUTH);

        // Dir scan
        JPanel dirCard = cardPanel("DIRECTORY SCANNER", ACCENT_BLUE);
        JTextField dirPath  = new JTextField(28);
        JButton browseDir   = cyberButton("Browse",       ACCENT_BLUE);
        JButton scanDir     = cyberButton("Scan Dir",   ACCENT_BLUE);
        JProgressBar prog   = new JProgressBar();
        prog.setBackground(BG_DARK); prog.setForeground(ACCENT_BLUE);
        JTextArea dirOut    = consoleArea();

        JPanel dirCtrl = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        dirCtrl.setOpaque(false);
        dirCtrl.add(label("Dir:")); dirCtrl.add(dirPath);
        dirCtrl.add(browseDir); dirCtrl.add(scanDir);

        JPanel dirBottom = new JPanel(new BorderLayout(0, 4));
        dirBottom.setOpaque(false);
        dirBottom.add(darkScroll(dirOut), BorderLayout.CENTER);
        dirBottom.add(prog, BorderLayout.SOUTH);
        dirCard.add(dirCtrl, BorderLayout.CENTER);
        dirCard.add(dirBottom, BorderLayout.SOUTH);

        panel.add(fileCard); panel.add(dirCard);

        browse.addActionListener(e -> {
            JFileChooser fc = new JFileChooser();
            if (fc.showOpenDialog(this) == JFileChooser.APPROVE_OPTION)
                filePath.setText(fc.getSelectedFile().getAbsolutePath());
        });
        browseDir.addActionListener(e -> {
            JFileChooser fc = new JFileChooser();
            fc.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
            if (fc.showOpenDialog(this) == JFileChooser.APPROVE_OPTION)
                dirPath.setText(fc.getSelectedFile().getAbsolutePath());
        });
        scanFile.addActionListener(e -> {
            if (!filePath.getText().isEmpty()) {
                fileOut.setText("[>] Scanning: " + filePath.getText() + "\n");
                executePythonScript("virus_scanner.py", new String[]{"file", filePath.getText(), VT_API_KEY}, fileOut);
            }
        });
        scanDir.addActionListener(e -> {
            if (!dirPath.getText().isEmpty()) {
                dirOut.setText("[>] Scanning: " + dirPath.getText() + "\n");
                executePythonScript("virus_scanner.py", new String[]{"dir", dirPath.getText(), VT_API_KEY}, dirOut);
            }
        });
        return panel;
    }

    // ── Process Monitor ──────────────────────────────────────────────────────
    private JPanel createProcessMonitorPanel() {
        JPanel panel = new JPanel(new BorderLayout(10, 10));
        panel.setBorder(BorderFactory.createEmptyBorder(14, 14, 14, 14));

        JButton refreshBtn = cyberButton("Refresh",          ACCENT_CYAN);
        JButton scanAllBtn = cyberButton("VirusTotal Scan",  ACCENT_AMBER);
        JButton killBtn    = cyberButton("Kill Process",      ACCENT_RED);

        JPanel btnRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        btnRow.setOpaque(false);
        btnRow.add(refreshBtn); btnRow.add(scanAllBtn); btnRow.add(killBtn);

        String[] cols = {"PID","Process Name","CPU %","Memory (MB)","Status","Threat Level"};
        DefaultTableModel model = new DefaultTableModel(cols, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        JTable table = new JTable(model);
        table.setBackground(BG_CARD);
        table.setForeground(TEXT_PRIMARY);
        table.setSelectionBackground(new Color(ACCENT_BLUE.getRed(), ACCENT_BLUE.getGreen(), ACCENT_BLUE.getBlue(), 80));
        table.setSelectionForeground(TEXT_PRIMARY);
        table.setGridColor(BORDER_COLOR);
        table.setRowHeight(26);
        table.getTableHeader().setBackground(BG_PANEL);
        table.getTableHeader().setForeground(ACCENT_CYAN);
        table.getTableHeader().setFont(new Font("Courier New", Font.BOLD, 11));

        JTextArea threatArea = consoleArea();
        threatArea.setForeground(ACCENT_RED);

        JPanel threatCard = cardPanel("THREAT DETECTION ALERTS", ACCENT_RED);
        threatCard.add(darkScroll(threatArea), BorderLayout.CENTER);
        threatCard.setPreferredSize(new Dimension(0, 160));

        panel.add(btnRow, BorderLayout.NORTH);
        panel.add(new JScrollPane(table), BorderLayout.CENTER);
        panel.add(threatCard, BorderLayout.SOUTH);

        ((JScrollPane)panel.getComponent(1)).setBackground(BG_CARD);
        ((JScrollPane)panel.getComponent(1)).getViewport().setBackground(BG_CARD);
        ((JScrollPane)panel.getComponent(1)).setBorder(BorderFactory.createLineBorder(BORDER_COLOR));

        refreshBtn.addActionListener(e -> {
            model.setRowCount(0);
            threatArea.setText("[>] Loading processes...\n");
            executePythonScript("process_monitor.py", new String[]{"list", VT_API_KEY}, threatArea, model);
        });
        scanAllBtn.addActionListener(e -> {
            threatArea.setText("[>] Scanning all via VirusTotal...\n");
            executePythonScript("process_monitor.py", new String[]{"scan_all", VT_API_KEY}, threatArea);
        });
        killBtn.addActionListener(e -> {
            int row = table.getSelectedRow();
            if (row >= 0) {
                String pid = (String) model.getValueAt(row, 0);
                String name = (String) model.getValueAt(row, 1);
                if (JOptionPane.showConfirmDialog(this,
                        "Kill process " + name + " (PID: " + pid + ")?",
                        "Confirm Kill", JOptionPane.YES_NO_OPTION) == JOptionPane.YES_OPTION) {
                    executePythonScript("process_monitor.py", new String[]{"kill", pid}, threatArea);
                    refreshBtn.doClick();
                }
            }
        });
        return panel;
    }

    // ── URL Scanner ──────────────────────────────────────────────────────────
    private JPanel createURLScannerPanel() {
        JPanel panel = new JPanel(new BorderLayout(10, 10));
        panel.setBorder(BorderFactory.createEmptyBorder(14, 14, 14, 14));

        JTextField urlField  = new JTextField(36);
        JButton scanBtn  = cyberButton("Scan URL",   ACCENT_CYAN);
        JButton bulkBtn  = cyberButton("Bulk Scan",  ACCENT_BLUE);

        JPanel ctrlRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        ctrlRow.setOpaque(false);
        ctrlRow.add(label("URL:")); ctrlRow.add(urlField);
        ctrlRow.add(scanBtn); ctrlRow.add(bulkBtn);

        JTextArea resultArea = consoleArea();
        resultArea.setText("[ URL Reputation Scanner ]\n> Powered by VirusTotal API\n");

        // Legend
        JPanel legend = new JPanel(new FlowLayout(FlowLayout.LEFT, 16, 4));
        legend.setBackground(BG_CARD);
        legend.setBorder(BorderFactory.createLineBorder(BORDER_COLOR));
        legend.add(badge("SAFE",       ACCENT_GREEN));
        legend.add(badge("SUSPICIOUS", ACCENT_AMBER));
        legend.add(badge("MALICIOUS",  ACCENT_RED));
        legend.add(badge("UNKNOWN",    TEXT_MUTED));

        panel.add(ctrlRow,             BorderLayout.NORTH);
        panel.add(darkScroll(resultArea), BorderLayout.CENTER);
        panel.add(legend,              BorderLayout.SOUTH);

        scanBtn.addActionListener(e -> {
            if (!urlField.getText().isEmpty()) {
                resultArea.setText("[>] Scanning: " + urlField.getText() + "\n");
                executePythonScript("virus_scanner.py", new String[]{"url", urlField.getText(), VT_API_KEY}, resultArea);
            }
        });
        bulkBtn.addActionListener(e -> {
            String urls = JOptionPane.showInputDialog(this, "Enter URLs (one per line):", "Bulk Scan", JOptionPane.QUESTION_MESSAGE);
            if (urls != null && !urls.isEmpty()) {
                resultArea.setText("[>] Bulk scanning...\n");
                executePythonScript("virus_scanner.py", new String[]{"bulk_urls", urls, VT_API_KEY}, resultArea);
            }
        });
        return panel;
    }

    // ── Hardware Monitor ─────────────────────────────────────────────────────
    // AUTO-REFRESH REMOVED: only manual refresh buttons
    private JPanel createHardwareMonitorPanel() {
        JPanel panel = new JPanel(new GridLayout(2, 1, 10, 10));
        panel.setBorder(BorderFactory.createEmptyBorder(14, 14, 14, 14));

        // Camera
        JPanel camCard = cardPanel("CAMERA ACCESS MONITOR", ACCENT_CYAN);
        JTextArea camArea = consoleArea();
        camArea.setText("[ Camera Monitor ]\n> Click 'Refresh' to check camera access.\n");
        JButton camRefresh = cyberButton("Refresh Camera Status", ACCENT_CYAN);
        camCard.add(camRefresh, BorderLayout.CENTER);
        camCard.add(darkScroll(camArea), BorderLayout.SOUTH);

        // Mic
        JPanel micCard = cardPanel("MICROPHONE ACCESS MONITOR", ACCENT_BLUE);
        JTextArea micArea = consoleArea();
        micArea.setText("[ Microphone Monitor ]\n> Click 'Refresh' to check microphone access.\n");
        JButton micRefresh = cyberButton("Refresh Mic Status", ACCENT_BLUE);
        micCard.add(micRefresh, BorderLayout.CENTER);
        micCard.add(darkScroll(micArea), BorderLayout.SOUTH);

        panel.add(camCard);
        panel.add(micCard);

        // ── Buttons fire ONLY on click — no Timer ──
        camRefresh.addActionListener(e -> {
            camArea.setText("[>] Checking camera access...\n");
            executePythonScript("hardware_monitor.py", new String[]{"camera"}, camArea);
        });
        micRefresh.addActionListener(e -> {
            micArea.setText("[>] Checking microphone access...\n");
            executePythonScript("hardware_monitor.py", new String[]{"microphone"}, micArea);
        });

        return panel;
    }

    // ── Honeypot ─────────────────────────────────────────────────────────────
    private JPanel createHoneypotPanel() {
        JPanel panel = new JPanel(new BorderLayout(10, 10));
        panel.setBorder(BorderFactory.createEmptyBorder(14, 14, 14, 14));

        JTextField portField = new JTextField("4444", 6);
        JButton startBtn  = cyberButton("Start Honeypot", ACCENT_GREEN);
        JButton stopBtn   = cyberButton("Stop Honeypot",  ACCENT_RED);
        JLabel statusLbl  = badge("STOPPED", ACCENT_RED);

        JPanel ctrlRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 0));
        ctrlRow.setOpaque(false);
        ctrlRow.add(label("Port:")); ctrlRow.add(portField);
        ctrlRow.add(startBtn); ctrlRow.add(stopBtn); ctrlRow.add(statusLbl);

        JTextArea logArea = consoleArea();
        logArea.setText("[ Honeypot Listener ]\n> Start the honeypot to begin capture.\n");

        panel.add(ctrlRow, BorderLayout.NORTH);
        panel.add(darkScroll(logArea), BorderLayout.CENTER);

        startBtn.addActionListener(e -> {
            int port = Integer.parseInt(portField.getText().trim());
            logArea.setText("[>] Starting honeypot on port " + port + "...\n");
            executePythonScript("honeypot.py", new String[]{"start", String.valueOf(port)}, logArea);
            statusLbl.setText("RUNNING :" + port);
            statusLbl.setForeground(ACCENT_GREEN);
            new Thread(() -> {
                while (true) {
                    try {
                        Thread.sleep(1000);
                        File lf = new File("honeypot_log.txt");
                        if (lf.exists()) {
                            StringBuilder sb = new StringBuilder();
                            try (BufferedReader r = new BufferedReader(new FileReader(lf))) {
                                String ln; while ((ln = r.readLine()) != null) sb.append(ln).append("\n");
                            }
                            final String txt = sb.toString();
                            SwingUtilities.invokeLater(() -> { if (!txt.equals(logArea.getText())) logArea.setText(txt); });
                        }
                    } catch (Exception ex) { break; }
                }
            }).start();
        });
        stopBtn.addActionListener(e -> {
            Process p = runningProcesses.get("honeypot.py");
            if (p != null && p.isAlive()) {
                p.destroy(); logArea.append("\n[!] Honeypot stopped.\n");
                statusLbl.setText("STOPPED"); statusLbl.setForeground(ACCENT_RED);
            }
        });
        return panel;
    }

    // ── Network Tracker ──────────────────────────────────────────────────────
    private JPanel createNetworkTrackerPanel() {
        JPanel panel = new JPanel(new BorderLayout(10, 10));
        panel.setBorder(BorderFactory.createEmptyBorder(14, 14, 14, 14));

        JButton startBtn = cyberButton("Start Tracking",   ACCENT_GREEN);
        JButton stopBtn  = cyberButton("Stop",             ACCENT_RED);
        JButton logsBtn  = cyberButton("View Logs",       ACCENT_AMBER);

        JPanel btnRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        btnRow.setOpaque(false);
        btnRow.add(startBtn); btnRow.add(stopBtn); btnRow.add(logsBtn);

        JTextArea tracker = consoleArea();
        tracker.setText("[ Network Scan Detection ]\n> Click 'Start Tracking' to begin monitoring.\n");

        panel.add(btnRow, BorderLayout.NORTH);
        panel.add(darkScroll(tracker), BorderLayout.CENTER);

        startBtn.addActionListener(e -> {
            tracker.setText("[>] Starting network tracker...\n");
            executePythonScript("network_tracker.py", new String[]{"start"}, tracker);
        });
        stopBtn.addActionListener(e -> {
            Process p = runningProcesses.get("network_tracker.py");
            if (p != null && p.isAlive()) { p.destroy(); tracker.append("\n[!] Tracker stopped.\n"); }
        });
        logsBtn.addActionListener(e -> {
            try { Desktop.getDesktop().open(new File("network_tracker.log")); }
            catch (IOException ex) { tracker.append("Error: " + ex.getMessage() + "\n"); }
        });
        return panel;
    }

    // ── Logs & Reports ───────────────────────────────────────────────────────
    private JPanel createLogsPanel() {
        JPanel panel = new JPanel(new BorderLayout(10, 10));
        panel.setBorder(BorderFactory.createEmptyBorder(14, 14, 14, 14));

        JButton refreshBtn = cyberButton("Refresh Logs",  ACCENT_CYAN);
        JButton exportBtn  = cyberButton("Export Report", ACCENT_GREEN);
        JButton clearBtn   = cyberButton("Clear",         ACCENT_RED);

        JPanel btnRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        btnRow.setOpaque(false);
        btnRow.add(refreshBtn); btnRow.add(exportBtn); btnRow.add(clearBtn);

        JTextArea logsArea = consoleArea();
        logsArea.setText("[ Logs & Reports ]\n> Click Refresh to load logs.\n");

        panel.add(btnRow, BorderLayout.NORTH);
        panel.add(darkScroll(logsArea), BorderLayout.CENTER);

        refreshBtn.addActionListener(e -> {
            StringBuilder sb = new StringBuilder();
            for (String lf : new String[]{"honeypot_log.txt","network_tracker.log","virus_scan.log"}) {
                File f = new File(lf);
                if (f.exists()) {
                    sb.append("\n=== ").append(lf).append(" ===\n");
                    try (BufferedReader r = new BufferedReader(new FileReader(f))) {
                        String ln; while ((ln = r.readLine()) != null) sb.append(ln).append("\n");
                    } catch (IOException ex) { sb.append("Error: ").append(ex.getMessage()).append("\n"); }
                }
            }
            logsArea.setText(sb.length() > 0 ? sb.toString() : "[ No log files found ]\n");
        });
        exportBtn.addActionListener(e -> {
            JFileChooser fc = new JFileChooser();
            if (fc.showSaveDialog(this) == JFileChooser.APPROVE_OPTION) {
                try (PrintWriter pw = new PrintWriter(fc.getSelectedFile())) {
                    pw.print(logsArea.getText());
                    JOptionPane.showMessageDialog(this, "Report exported.");
                } catch (IOException ex) {
                    JOptionPane.showMessageDialog(this, "Error: " + ex.getMessage());
                }
            }
        });
        clearBtn.addActionListener(e -> logsArea.setText(""));
        return panel;
    }

    // ── Status bar ───────────────────────────────────────────────────────────
    private JPanel createStatusPanel() {
        JPanel panel = new JPanel(new FlowLayout(FlowLayout.LEFT, 16, 4)) {
            @Override protected void paintComponent(Graphics g) {
                g.setColor(BG_DARK);
                g.fillRect(0, 0, getWidth(), getHeight());
                g.setColor(BORDER_COLOR);
                g.drawLine(0, 0, getWidth(), 0);
            }
        };
        panel.setOpaque(false);

        JLabel statusLbl = badge("SYSTEM PROTECTED", ACCENT_GREEN);
        JLabel timeLbl   = new JLabel();
        timeLbl.setFont(new Font("Courier New", Font.PLAIN, 11));
        timeLbl.setForeground(TEXT_MUTED);

        panel.add(statusLbl);
        panel.add(timeLbl);

        clockTimer = new javax.swing.Timer(1000, e ->
                timeLbl.setText(new Date().toString()));
        clockTimer.start();
        return panel;
    }

    // ── Helpers ──────────────────────────────────────────────────────────────
    private static JLabel label(String text) {
        JLabel l = new JLabel(text);
        l.setFont(new Font("Courier New", Font.PLAIN, 12));
        l.setForeground(TEXT_MUTED);
        return l;
    }

    private static JCheckBox darkCheck(String text) {
        JCheckBox cb = new JCheckBox(text);
        cb.setOpaque(false);
        cb.setForeground(TEXT_MUTED);
        cb.setFont(new Font("Courier New", Font.PLAIN, 11));
        return cb;
    }

    private String buildNmapOptions(String scanType, boolean decoy, boolean frag, boolean rand, String timing) {
        StringBuilder opts = new StringBuilder();
        switch (scanType) {
            case "Quick Scan":          opts.append("-T4 -F"); break;
            case "Full Port Scan":      opts.append("-p-"); break;
            case "OS Detection":        opts.append("-O"); break;
            case "Service Version":     opts.append("-sV"); break;
            case "Stealth Scan":        opts.append("-sS"); break;
            case "UDP Scan":            opts.append("-sU"); break;
            case "Aggressive Scan":     opts.append("-A"); break;
            case "Script Scan":         opts.append("-sC"); break;
            case "Firewall Detection":  opts.append("-sA -Pn"); break;
            case "Vulnerability Scan":  opts.append("--script vuln"); break;
        }
        if (decoy)           opts.append(" -D RND:10");
        if (frag)            opts.append(" -f");
        if (rand)            opts.append(" --randomize-hosts");
        if (!timing.isEmpty()) opts.append(" -").append(timing);
        return opts.toString();
    }

    private void executePythonScript(String script, String[] args, JTextArea out) {
        executePythonScript(script, args, out, null);
    }

    private void executePythonScript(String script, String[] args, JTextArea out, DefaultTableModel tableModel) {
        new Thread(() -> {
            try {
                String py = osType.toLowerCase().contains("windows") ? "python" : "python3";
                String[] cmd = new String[args.length + 2];
                cmd[0] = py; cmd[1] = "scripts/" + script;
                System.arraycopy(args, 0, cmd, 2, args.length);
                ProcessBuilder pb = new ProcessBuilder(cmd);
                pb.redirectErrorStream(true);
                Process proc = pb.start();
                runningProcesses.put(script, proc);
                try (BufferedReader reader = new BufferedReader(
                        new InputStreamReader(proc.getInputStream(), "UTF-8"))) {
                    String line;
                    while ((line = reader.readLine()) != null) {
                        final String fl = line;
                        SwingUtilities.invokeLater(() -> {
                            out.append(fl + "\n");
                            out.setCaretPosition(out.getDocument().getLength());
                            if (tableModel != null && fl.startsWith("PROC:")) {
                                String[] p = fl.substring(5).split("\\|");
                                if (p.length >= 5)
                                    tableModel.addRow(new Object[]{p[0],p[1],p[2],p[3],p[4],"Unknown"});
                            }
                        });
                    }
                }
                int code = proc.waitFor();
                SwingUtilities.invokeLater(() -> {
                    out.append("\n[Process exited: " + code + "]\n");
                    runningProcesses.remove(script);
                });
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() -> out.append("[ERROR] " + ex.getMessage() + "\n"));
            }
        }).start();
    }

    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> {
            try { UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName()); }
            catch (Exception ignored) {}
            new CyberSecuritySuite();
        });
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Setup Wizard
// ═══════════════════════════════════════════════════════════════════════════
class SetupWizard extends JDialog {
    private static final long serialVersionUID = 1L;

    private String  osType        = "";
    private boolean nmapInstalled = false;
    private boolean completed     = false;

    // colours (mirrors main class constants without static import)
    private static final Color BG_DARK   = CyberSecuritySuite.BG_DARK;
    private static final Color BG_PANEL  = CyberSecuritySuite.BG_PANEL;
    private static final Color BG_CARD   = CyberSecuritySuite.BG_CARD;
    private static final Color CYAN      = CyberSecuritySuite.ACCENT_CYAN;
    private static final Color BLUE      = CyberSecuritySuite.ACCENT_BLUE;
    private static final Color GREEN     = CyberSecuritySuite.ACCENT_GREEN;
    private static final Color RED       = CyberSecuritySuite.ACCENT_RED;
    private static final Color AMBER     = CyberSecuritySuite.ACCENT_AMBER;
    private static final Color TXT       = CyberSecuritySuite.TEXT_PRIMARY;
    private static final Color TXT_M     = CyberSecuritySuite.TEXT_MUTED;
    private static final Color BORDER    = CyberSecuritySuite.BORDER_COLOR;

    public SetupWizard(JFrame parent) {
        super(parent, "SecureSuite - Initial Setup", true);
        setSize(560, 480);
        setResizable(false);
        setLocationRelativeTo(parent);
        getContentPane().setBackground(BG_DARK);

        JPanel root = new JPanel(new CardLayout());
        root.setBackground(BG_DARK);

        // ── Page 1: OS selection ──────────────────────────────────────────
        JPanel osPage = wizardPage();

        JLabel step1 = stepLabel("STEP 1 OF 3");
        JLabel title1 = bigLabel("Select Your Operating System");
        JLabel sub1   = subLabel("SecureSuite will configure tools for the detected environment.");

        JRadioButton winRb  = wizardRadio("Windows");
        JRadioButton macRb  = wizardRadio("macOS");
        JRadioButton linRb  = wizardRadio("Linux");
        ButtonGroup osGrp = new ButtonGroup();
        osGrp.add(winRb); osGrp.add(macRb); osGrp.add(linRb);

        JButton next1 = CyberSecuritySuite.cyberButton("Next", CYAN);

        osPage.add(step1);
        osPage.add(Box.createVerticalStrut(6));
        osPage.add(title1);
        osPage.add(Box.createVerticalStrut(4));
        osPage.add(sub1);
        osPage.add(Box.createVerticalStrut(24));
        osPage.add(radioCard(winRb));
        osPage.add(Box.createVerticalStrut(8));
        osPage.add(radioCard(macRb));
        osPage.add(Box.createVerticalStrut(8));
        osPage.add(radioCard(linRb));
        osPage.add(Box.createVerticalStrut(24));
        osPage.add(alignRight(next1));

        // ── Page 2: Nmap ─────────────────────────────────────────────────
        JPanel nmapPage = wizardPage();

        JLabel step2  = stepLabel("STEP 2 OF 3");
        JLabel title2 = bigLabel("Nmap Installation");
        JLabel sub2   = subLabel("Nmap is required for network scanning features.");

        JRadioButton yesRb = wizardRadio("Yes - Nmap is already installed");
        JRadioButton noRb  = wizardRadio("No  - Install Nmap now");
        ButtonGroup nmapGrp = new ButtonGroup();
        nmapGrp.add(yesRb); nmapGrp.add(noRb);

        JTextArea installLog = new JTextArea(4, 40);
        installLog.setBackground(new Color(8, 10, 18));
        installLog.setForeground(CYAN);
        installLog.setFont(new Font("Courier New", Font.PLAIN, 11));
        installLog.setEditable(false);
        installLog.setText("[ Installation terminal ]\n> Select 'No' and click Install to proceed.\n");
        JScrollPane installScroll = new JScrollPane(installLog);
        installScroll.setBackground(new Color(8, 10, 18));
        installScroll.getViewport().setBackground(new Color(8, 10, 18));
        installScroll.setBorder(BorderFactory.createLineBorder(BORDER, 1));
        installScroll.setVisible(false);

        JButton installBtn = CyberSecuritySuite.cyberButton("Install Nmap", AMBER);
        installBtn.setVisible(false);
        JButton back2  = CyberSecuritySuite.cyberButton("Back",  TXT_M);
        JButton next2  = CyberSecuritySuite.cyberButton("Next",  CYAN);

        noRb.addActionListener(e -> { installBtn.setVisible(true); installScroll.setVisible(true); nmapPage.revalidate(); });
        yesRb.addActionListener(e -> { installBtn.setVisible(false); installScroll.setVisible(false); nmapPage.revalidate(); });

        nmapPage.add(step2);
        nmapPage.add(Box.createVerticalStrut(6));
        nmapPage.add(title2);
        nmapPage.add(Box.createVerticalStrut(4));
        nmapPage.add(sub2);
        nmapPage.add(Box.createVerticalStrut(20));
        nmapPage.add(radioCard(yesRb));
        nmapPage.add(Box.createVerticalStrut(8));
        nmapPage.add(radioCard(noRb));
        nmapPage.add(Box.createVerticalStrut(10));
        nmapPage.add(installBtn);
        nmapPage.add(Box.createVerticalStrut(8));
        nmapPage.add(installScroll);
        nmapPage.add(Box.createVerticalStrut(14));
        JPanel navRow2 = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        navRow2.setOpaque(false);
        navRow2.add(back2); navRow2.add(next2);
        nmapPage.add(navRow2);

        // ── Page 3: Complete ─────────────────────────────────────────────
        JPanel donePage = wizardPage();
        donePage.setAlignmentX(Component.CENTER_ALIGNMENT);

        JLabel step3   = stepLabel("STEP 3 OF 3");
        JLabel checkLbl = new JLabel("[OK]");
        checkLbl.setFont(new Font("Courier New", Font.BOLD, 36));
        checkLbl.setForeground(GREEN);
        checkLbl.setAlignmentX(Component.LEFT_ALIGNMENT);

        JLabel doneTitle = bigLabel("Setup Complete!");
        JLabel doneSub   = subLabel("SecureSuite is configured and ready to launch.");
        JButton finishBtn = CyberSecuritySuite.cyberButton("Launch SecureSuite", GREEN);
        finishBtn.setPreferredSize(new Dimension(220, 38));

        donePage.add(step3);
        donePage.add(Box.createVerticalStrut(20));
        donePage.add(checkLbl);
        donePage.add(Box.createVerticalStrut(12));
        donePage.add(doneTitle);
        donePage.add(Box.createVerticalStrut(6));
        donePage.add(doneSub);
        donePage.add(Box.createVerticalStrut(30));
        donePage.add(finishBtn);

        CardLayout cl = (CardLayout) root.getLayout();
        root.add(osPage,   "os");
        root.add(nmapPage, "nmap");
        root.add(donePage, "done");

        // ── Nav actions ───────────────────────────────────────────────────
        next1.addActionListener(e -> {
            if      (winRb.isSelected()) osType = "Windows";
            else if (macRb.isSelected()) osType = "macOS";
            else if (linRb.isSelected()) osType = "Linux";
            else { JOptionPane.showMessageDialog(this, "Please select your OS."); return; }
            cl.show(root, "nmap");
        });

        back2.addActionListener(e -> cl.show(root, "os"));

        next2.addActionListener(e -> {
            nmapInstalled = yesRb.isSelected();
            cl.show(root, "done");
        });

        installBtn.addActionListener(e -> runNmapInstall(osType, installLog));

        finishBtn.addActionListener(e -> { completed = true; dispose(); });

        setContentPane(root);
        setDefaultCloseOperation(JDialog.DISPOSE_ON_CLOSE);
    }

    // ── Nmap auto-install via OS package manager ──────────────────────────
    private void runNmapInstall(String os, JTextArea log) {
        log.setText("[>] Detecting OS: " + os + "\n[>] Launching installation...\n\n");
        new Thread(() -> {
            try {
                String[] cmd;
                if (os.equals("Windows")) {
                    // Try winget first, fall back to choco
                    cmd = new String[]{"cmd", "/c",
                        "winget install -e --id Insecure.Nmap || " +
                        "choco install nmap -y || " +
                        "echo MANUAL: Please download from https://nmap.org/download.html"};
                } else if (os.equals("macOS")) {
                    cmd = new String[]{"bash", "-c",
                        "which brew > /dev/null 2>&1 && brew install nmap || " +
                        "(echo '[!] Homebrew not found. Installing Homebrew first...' && " +
                        "/bin/bash -c \"$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)\" && " +
                        "brew install nmap)"};
                } else { // Linux
                    cmd = new String[]{"bash", "-c",
                        "which apt > /dev/null 2>&1 && sudo apt update && sudo apt install -y nmap || " +
                        "which dnf > /dev/null 2>&1 && sudo dnf install -y nmap || " +
                        "which yum > /dev/null 2>&1 && sudo yum install -y nmap || " +
                        "which pacman > /dev/null 2>&1 && sudo pacman -S --noconfirm nmap || " +
                        "echo '[!] Unknown package manager. Install nmap manually.'"};
                }

                ProcessBuilder pb = new ProcessBuilder(cmd);
                pb.redirectErrorStream(true);
                Process proc = pb.start();
                try (BufferedReader r = new BufferedReader(
                        new InputStreamReader(proc.getInputStream(), "UTF-8"))) {
                    String line;
                    while ((line = r.readLine()) != null) {
                        final String fl = line;
                        SwingUtilities.invokeLater(() -> {
                            log.append(fl + "\n");
                            log.setCaretPosition(log.getDocument().getLength());
                        });
                    }
                }
                int code = proc.waitFor();
                SwingUtilities.invokeLater(() -> {
                    if (code == 0) {
                        log.append("\n[OK] Nmap installed successfully!\n");
                        nmapInstalled = true;
                    } else {
                        log.append("\n[!] Installation finished with exit code: " + code + "\n");
                        log.append("[i] If Nmap is not found, please install manually from https://nmap.org\n");
                    }
                });
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() ->
                    log.append("[ERROR] " + ex.getMessage() + "\n"));
            }
        }).start();
    }

    // ── Wizard UI helpers ─────────────────────────────────────────────────
    private static JPanel wizardPage() {
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS));
        p.setBackground(BG_DARK);
        p.setBorder(BorderFactory.createEmptyBorder(28, 36, 28, 36));
        return p;
    }

    private static JLabel stepLabel(String text) {
        JLabel l = new JLabel(text);
        l.setFont(new Font("Courier New", Font.BOLD, 10));
        l.setForeground(CYAN);
        l.setAlignmentX(Component.LEFT_ALIGNMENT);
        return l;
    }
    private static JLabel bigLabel(String text) {
        JLabel l = new JLabel(text);
        l.setFont(new Font("Courier New", Font.BOLD, 20));
        l.setForeground(TXT);
        l.setAlignmentX(Component.LEFT_ALIGNMENT);
        return l;
    }
    private static JLabel subLabel(String text) {
        JLabel l = new JLabel(text);
        l.setFont(new Font("Courier New", Font.PLAIN, 12));
        l.setForeground(TXT_M);
        l.setAlignmentX(Component.LEFT_ALIGNMENT);
        return l;
    }
    private static JRadioButton wizardRadio(String text) {
        JRadioButton rb = new JRadioButton(text);
        rb.setFont(new Font("Courier New", Font.PLAIN, 13));
        rb.setForeground(TXT);
        rb.setBackground(BG_CARD);
        rb.setOpaque(false);
        rb.setFocusPainted(false);
        rb.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        return rb;
    }
    private static JPanel radioCard(JRadioButton rb) {
        JPanel p = new JPanel(new BorderLayout());
        p.setBackground(BG_CARD);
        p.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER, 1),
                BorderFactory.createEmptyBorder(10, 14, 10, 14)));
        p.add(rb, BorderLayout.CENTER);
        p.setMaximumSize(new Dimension(Integer.MAX_VALUE, 50));
        p.setAlignmentX(Component.LEFT_ALIGNMENT);
        return p;
    }
    private static JPanel alignRight(JButton btn) {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
        p.setOpaque(false);
        p.setAlignmentX(Component.LEFT_ALIGNMENT);
        p.setMaximumSize(new Dimension(Integer.MAX_VALUE, 40));
        p.add(btn);
        return p;
    }

    public String  getOsType()       { return osType; }
    public boolean isNmapInstalled() { return nmapInstalled; }
    public boolean isCompleted()     { return completed; }
}