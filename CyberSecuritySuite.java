// CyberSecuritySuite.java
import java.awt.*;
import java.io.*;
import java.util.*;
import javax.swing.*;
import javax.swing.table.*;

public class CyberSecuritySuite extends JFrame {
    private static final long serialVersionUID = 1L;
    
    private JTabbedPane tabbedPane;
    private JTextArea outputArea;
    private String osType;
    private boolean nmapInstalled;
    private javax.swing.Timer refreshTimer;  // Explicit Swing Timer
    private javax.swing.Timer clockTimer;     // Explicit Swing Timer
    private final Map<String, Process> runningProcesses = new HashMap<>();
    
    // VirusTotal API Key
    private static final String VT_API_KEY = "344a64bf1f9eb9a734e32beaff7596314aa7bfd22dae6fb27108130dd2c997d4";
    
    public CyberSecuritySuite() {
        setTitle("Secure Suite - Advanced Protection Platform");
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setSize(1200, 800);
        setLocationRelativeTo(null);

        // Run setup first
        if (!runSetup()) {
            System.exit(0);
        }
        
        initializeUI();
        startHoneypot();
        startNetworkTracker();
        
        setVisible(true);
    }
    
    private boolean runSetup() {
        SetupWizard wizard = new SetupWizard(this);
        wizard.setVisible(true);
        
        osType = wizard.getOsType();
        nmapInstalled = wizard.isNmapInstalled();
        
        return wizard.isCompleted();
    }
    
    private void initializeUI() {
        setLayout(new BorderLayout());
        
        // Header
        JPanel headerPanel = createHeaderPanel();
        add(headerPanel, BorderLayout.NORTH);
        
        // Tabbed Pane
        tabbedPane = new JTabbedPane();
        tabbedPane.addTab("Network Scanner", createNetworkScannerPanel());
        tabbedPane.addTab("Virus Scanner", createVirusScannerPanel());
        tabbedPane.addTab("Process Monitor", createProcessMonitorPanel());
        tabbedPane.addTab("URL Scanner", createURLScannerPanel());
        tabbedPane.addTab("Hardware Monitor", createHardwareMonitorPanel());
        tabbedPane.addTab("Honeypot", createHoneypotPanel());
        tabbedPane.addTab("Network Tracker", createNetworkTrackerPanel());
        tabbedPane.addTab("Logs & Reports", createLogsPanel());
        
        add(tabbedPane, BorderLayout.CENTER);
        
        // Status bar
        JPanel statusPanel = createStatusPanel();
        add(statusPanel, BorderLayout.SOUTH);
    }
    
    private JPanel createHeaderPanel() {
        JPanel panel = new JPanel(new BorderLayout());
        panel.setBackground(new Color(30, 30, 40));
        panel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        
        JLabel title = new JLabel("Secure Suite v1.0");
        title.setFont(new Font("Arial", Font.BOLD, 24));
        title.setForeground(Color.WHITE);
        
        JLabel subtitle = new JLabel("Advanced Protection & Monitoring Platform");
        subtitle.setFont(new Font("Arial", Font.PLAIN, 12));
        subtitle.setForeground(Color.LIGHT_GRAY);
        
        JPanel textPanel = new JPanel(new BorderLayout());
        textPanel.setOpaque(false);
        textPanel.add(title, BorderLayout.NORTH);
        textPanel.add(subtitle, BorderLayout.SOUTH);
        
        JLabel osLabel = new JLabel("OS: " + osType + " | Nmap: " + (nmapInstalled ? "✓" : "✗"));
        osLabel.setForeground(Color.WHITE);
        osLabel.setFont(new Font("Arial", Font.PLAIN, 12));
        
        panel.add(textPanel, BorderLayout.WEST);
        panel.add(osLabel, BorderLayout.EAST);
        
        return panel;
    }
    
    private JPanel createNetworkScannerPanel() {
        JPanel panel = new JPanel(new BorderLayout(10, 10));
        panel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        
        // Control Panel
        JPanel controlPanel = new JPanel(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(5, 5, 5, 5);
        
        JLabel targetLabel = new JLabel("Target (IP/Range):");
        JTextField targetField = new JTextField("192.168.1.0/24", 20);
        JComboBox<String> scanTypeCombo = new JComboBox<>(new String[]{
            "Quick Scan", "Full Port Scan", "OS Detection", "Service Version", 
            "Stealth Scan", "UDP Scan", "Aggressive Scan", "Script Scan",
            "Firewall Detection", "Vulnerability Scan"
        });
        JButton scanButton = new JButton("Start Scan");
        JButton stopButton = new JButton("Stop Scan");
        
        gbc.gridx = 0; gbc.gridy = 0;
        controlPanel.add(targetLabel, gbc);
        gbc.gridx = 1;
        controlPanel.add(targetField, gbc);
        gbc.gridx = 2;
        controlPanel.add(new JLabel("Scan Type:"), gbc);
        gbc.gridx = 3;
        controlPanel.add(scanTypeCombo, gbc);
        gbc.gridx = 4;
        controlPanel.add(scanButton, gbc);
        gbc.gridx = 5;
        controlPanel.add(stopButton, gbc);
        
        // Results Area
        JTextArea scanResults = new JTextArea();
        scanResults.setEditable(false);
        scanResults.setFont(new Font("Monospaced", Font.PLAIN, 12));
        JScrollPane scrollPane = new JScrollPane(scanResults);
        
        panel.add(controlPanel, BorderLayout.NORTH);
        panel.add(scrollPane, BorderLayout.CENTER);
        
        // Scan Options Panel
        JPanel optionsPanel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        optionsPanel.setBorder(BorderFactory.createTitledBorder("Advanced Options"));
        
        JCheckBox decoyCheck = new JCheckBox("Use Decoy IPs");
        JCheckBox fragmentCheck = new JCheckBox("Packet Fragmentation");
        JCheckBox randomizeCheck = new JCheckBox("Randomize Targets");
        JCheckBox timingCheck = new JCheckBox("Slow Timing (Stealth)");
        JTextField timingField = new JTextField("T2", 3);
        
        optionsPanel.add(decoyCheck);
        optionsPanel.add(fragmentCheck);
        optionsPanel.add(randomizeCheck);
        optionsPanel.add(timingCheck);
        optionsPanel.add(new JLabel("Timing:"));
        optionsPanel.add(timingField);
        
        panel.add(optionsPanel, BorderLayout.SOUTH);
        
        scanButton.addActionListener(e -> {
            String target = targetField.getText();
            String scanType = (String) scanTypeCombo.getSelectedItem();
            String options = buildNmapOptions(scanType, decoyCheck.isSelected(), 
                fragmentCheck.isSelected(), randomizeCheck.isSelected(), 
                timingCheck.isSelected() ? timingField.getText() : "");
            
            scanResults.setText("Scanning " + target + " with " + scanType + "...\n");
            executePythonScript("network_scanner.py", 
                new String[]{target, scanType, options, osType}, 
                scanResults);
        });
        
        stopButton.addActionListener(e -> {
            Process p = runningProcesses.get("network_scanner.py");
            if (p != null && p.isAlive()) {
                p.destroy();
                scanResults.append("\n[!] Scan stopped by user\n");
            }
        });
        
        return panel;
    }
    
    private JPanel createVirusScannerPanel() {
        JPanel panel = new JPanel(new BorderLayout(10, 10));
        panel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        
        // File Scanner
        JPanel fileScannerPanel = new JPanel(new BorderLayout());
        fileScannerPanel.setBorder(BorderFactory.createTitledBorder("File Virus Scanner"));
        
        JPanel fileControlPanel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        JTextField filePathField = new JTextField(30);
        JButton browseButton = new JButton("Browse");
        JButton scanFileButton = new JButton("Scan File");
        
        fileControlPanel.add(new JLabel("File:"));
        fileControlPanel.add(filePathField);
        fileControlPanel.add(browseButton);
        fileControlPanel.add(scanFileButton);
        
        JTextArea fileResultArea = new JTextArea(5, 50);
        fileResultArea.setEditable(false);
        JScrollPane fileScrollPane = new JScrollPane(fileResultArea);
        
        fileScannerPanel.add(fileControlPanel, BorderLayout.NORTH);
        fileScannerPanel.add(fileScrollPane, BorderLayout.CENTER);
        
        // Directory Scanner
        JPanel dirScannerPanel = new JPanel(new BorderLayout());
        dirScannerPanel.setBorder(BorderFactory.createTitledBorder("Directory Scanner"));
        
        JPanel dirControlPanel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        JTextField dirPathField = new JTextField(30);
        JButton browseDirButton = new JButton("Browse");
        JButton scanDirButton = new JButton("Scan Directory");
        JProgressBar progressBar = new JProgressBar();
        
        dirControlPanel.add(new JLabel("Directory:"));
        dirControlPanel.add(dirPathField);
        dirControlPanel.add(browseDirButton);
        dirControlPanel.add(scanDirButton);
        
        JTextArea dirResultArea = new JTextArea(8, 50);
        dirResultArea.setEditable(false);
        JScrollPane dirScrollPane = new JScrollPane(dirResultArea);
        
        dirScannerPanel.add(dirControlPanel, BorderLayout.NORTH);
        dirScannerPanel.add(dirScrollPane, BorderLayout.CENTER);
        dirScannerPanel.add(progressBar, BorderLayout.SOUTH);
        
        JPanel combinedPanel = new JPanel(new GridLayout(2, 1, 10, 10));
        combinedPanel.add(fileScannerPanel);
        combinedPanel.add(dirScannerPanel);
        
        panel.add(combinedPanel, BorderLayout.CENTER);
        
        browseButton.addActionListener(e -> {
            JFileChooser chooser = new JFileChooser();
            if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
                filePathField.setText(chooser.getSelectedFile().getAbsolutePath());
            }
        });
        
        browseDirButton.addActionListener(e -> {
            JFileChooser chooser = new JFileChooser();
            chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
            if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
                dirPathField.setText(chooser.getSelectedFile().getAbsolutePath());
            }
        });
        
        scanFileButton.addActionListener(e -> {
            String filePath = filePathField.getText();
            if (!filePath.isEmpty()) {
                fileResultArea.setText("Scanning file: " + filePath + "\n");
                executePythonScript("virus_scanner.py", 
                    new String[]{"file", filePath, VT_API_KEY}, 
                    fileResultArea);
            }
        });
        
        scanDirButton.addActionListener(e -> {
            String dirPath = dirPathField.getText();
            if (!dirPath.isEmpty()) {
                dirResultArea.setText("Scanning directory: " + dirPath + "\n");
                executePythonScript("virus_scanner.py", 
                    new String[]{"dir", dirPath, VT_API_KEY}, 
                    dirResultArea);
            }
        });
        
        return panel;
    }
    
    private JPanel createProcessMonitorPanel() {
        JPanel panel = new JPanel(new BorderLayout(10, 10));
        panel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        
        JButton refreshButton = new JButton("Refresh Processes");
        JButton scanAllButton = new JButton("Scan All Processes with VirusTotal");
        JButton killProcessButton = new JButton("Kill Selected Process");
        
        JPanel buttonPanel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        buttonPanel.add(refreshButton);
        buttonPanel.add(scanAllButton);
        buttonPanel.add(killProcessButton);
        
        // Process Table
        String[] columns = {"PID", "Process Name", "CPU %", "Memory (MB)", "Status", "Threat Level"};
        DefaultTableModel tableModel = new DefaultTableModel(columns, 0);
        JTable processTable = new JTable(tableModel);
        processTable.setFillsViewportHeight(true);
        JScrollPane scrollPane = new JScrollPane(processTable);
        
        // Threat Detection Panel
        JTextArea threatArea = new JTextArea(5, 50);
        threatArea.setEditable(false);
        threatArea.setForeground(Color.RED);
        JScrollPane threatScroll = new JScrollPane(threatArea);
        threatScroll.setBorder(BorderFactory.createTitledBorder("Threat Detection Alerts"));
        
        panel.add(buttonPanel, BorderLayout.NORTH);
        panel.add(scrollPane, BorderLayout.CENTER);
        panel.add(threatScroll, BorderLayout.SOUTH);
        
        refreshButton.addActionListener(e -> {
            threatArea.setText("Loading processes...\n");
            executePythonScript("process_monitor.py", 
                new String[]{"list", VT_API_KEY}, 
                threatArea, tableModel);
        });
        
        scanAllButton.addActionListener(e -> {
            threatArea.setText("Scanning all processes with VirusTotal...\n");
            executePythonScript("process_monitor.py", 
                new String[]{"scan_all", VT_API_KEY}, 
                threatArea);
        });
        
        killProcessButton.addActionListener(e -> {
            int row = processTable.getSelectedRow();
            if (row >= 0) {
                String pid = (String) tableModel.getValueAt(row, 0);
                int confirm = JOptionPane.showConfirmDialog(this, 
                    "Kill process " + tableModel.getValueAt(row, 1) + " (PID: " + pid + ")?",
                    "Confirm Kill", JOptionPane.YES_NO_OPTION);
                if (confirm == JOptionPane.YES_OPTION) {
                    executePythonScript("process_monitor.py", 
                        new String[]{"kill", pid}, 
                        threatArea);
                    refreshButton.doClick();
                }
            }
        });
        
        return panel;
    }
    
    private JPanel createURLScannerPanel() {
        JPanel panel = new JPanel(new BorderLayout(10, 10));
        panel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        
        JPanel urlPanel = new JPanel(new BorderLayout());
        urlPanel.setBorder(BorderFactory.createTitledBorder("URL Security Scanner"));
        
        JPanel inputPanel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        JTextField urlField = new JTextField(40);
        JButton scanUrlButton = new JButton("Scan URL");
        JButton bulkScanButton = new JButton("Bulk Scan");
        
        inputPanel.add(new JLabel("URL:"));
        inputPanel.add(urlField);
        inputPanel.add(scanUrlButton);
        inputPanel.add(bulkScanButton);
        
        JTextArea urlResultArea = new JTextArea(15, 50);
        urlResultArea.setEditable(false);
        JScrollPane scrollPane = new JScrollPane(urlResultArea);
        
        urlPanel.add(inputPanel, BorderLayout.NORTH);
        urlPanel.add(scrollPane, BorderLayout.CENTER);
        
        // URL Reputation Indicators
        JPanel reputationPanel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        reputationPanel.setBorder(BorderFactory.createTitledBorder("URL Reputation Indicators"));
        reputationPanel.add(new JLabel("🟢 Safe  🟡 Suspicious  🔴 Malicious  ⚪ Unknown"));
        
        panel.add(urlPanel, BorderLayout.CENTER);
        panel.add(reputationPanel, BorderLayout.SOUTH);
        
        scanUrlButton.addActionListener(e -> {
            String url = urlField.getText();
            if (!url.isEmpty()) {
                urlResultArea.setText("Scanning URL: " + url + "\n");
                executePythonScript("virus_scanner.py", 
                    new String[]{"url", url, VT_API_KEY}, 
                    urlResultArea);
            }
        });
        
        bulkScanButton.addActionListener(e -> {
            String urls = JOptionPane.showInputDialog(this, 
                "Enter URLs (one per line):", "Bulk URL Scan", 
                JOptionPane.QUESTION_MESSAGE);
            if (urls != null && !urls.isEmpty()) {
                urlResultArea.setText("Bulk scanning URLs...\n");
                executePythonScript("virus_scanner.py", 
                    new String[]{"bulk_urls", urls, VT_API_KEY}, 
                    urlResultArea);
            }
        });
        
        return panel;
    }
    
    private JPanel createHardwareMonitorPanel() {
        JPanel panel = new JPanel(new GridLayout(2, 1, 10, 10));
        panel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        
        // Camera Monitor
        JPanel cameraPanel = new JPanel(new BorderLayout());
        cameraPanel.setBorder(BorderFactory.createTitledBorder("📷 Camera Access Monitor"));
        
        JTextArea cameraArea = new JTextArea(8, 50);
        cameraArea.setEditable(false);
        JScrollPane cameraScroll = new JScrollPane(cameraArea);
        
        JButton refreshCameraButton = new JButton("Refresh Camera Status");
        cameraPanel.add(refreshCameraButton, BorderLayout.NORTH);
        cameraPanel.add(cameraScroll, BorderLayout.CENTER);
        
        // Microphone Monitor
        JPanel micPanel = new JPanel(new BorderLayout());
        micPanel.setBorder(BorderFactory.createTitledBorder("🎤 Microphone Access Monitor"));
        
        JTextArea micArea = new JTextArea(8, 50);
        micArea.setEditable(false);
        JScrollPane micScroll = new JScrollPane(micArea);
        
        JButton refreshMicButton = new JButton("Refresh Microphone Status");
        micPanel.add(refreshMicButton, BorderLayout.NORTH);
        micPanel.add(micScroll, BorderLayout.CENTER);
        
        panel.add(cameraPanel);
        panel.add(micPanel);
        
        refreshCameraButton.addActionListener(e -> {
            cameraArea.setText("Checking camera access...\n");
            executePythonScript("hardware_monitor.py", 
                new String[]{"camera"}, 
                cameraArea);
        });
        
        refreshMicButton.addActionListener(e -> {
            micArea.setText("Checking microphone access...\n");
            executePythonScript("hardware_monitor.py", 
                new String[]{"microphone"}, 
                micArea);
        });
        
        // Auto-refresh every 5 seconds - Fixed Timer ambiguity
        refreshTimer = new javax.swing.Timer(5000, e -> {
            refreshCameraButton.doClick();
            refreshMicButton.doClick();
        });
        refreshTimer.start();
        
        return panel;
    }
    
    private JPanel createHoneypotPanel() {
        JPanel panel = new JPanel(new BorderLayout(10, 10));
        panel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        
        JPanel controlPanel = new JPanel(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(5, 5, 5, 5);
        
        JLabel portLabel = new JLabel("Honeypot Port:");
        JTextField portField = new JTextField("4444", 6);
        JButton startButton = new JButton("Start Honeypot");
        JButton stopButton = new JButton("Stop Honeypot");
        JLabel statusLabel = new JLabel("Status: Stopped");
        
        gbc.gridx = 0; gbc.gridy = 0;
        controlPanel.add(portLabel, gbc);
        gbc.gridx = 1;
        controlPanel.add(portField, gbc);
        gbc.gridx = 2;
        controlPanel.add(startButton, gbc);
        gbc.gridx = 3;
        controlPanel.add(stopButton, gbc);
        gbc.gridx = 4;
        controlPanel.add(statusLabel, gbc);
        
        JTextArea logArea = new JTextArea(15, 50);
        logArea.setEditable(false);
        logArea.setFont(new Font("Monospaced", Font.PLAIN, 11));
        JScrollPane scrollPane = new JScrollPane(logArea);
        scrollPane.setBorder(BorderFactory.createTitledBorder("Honeypot Activity Log"));
        
        panel.add(controlPanel, BorderLayout.NORTH);
        panel.add(scrollPane, BorderLayout.CENTER);
        
        startButton.addActionListener(e -> {
            int port = Integer.parseInt(portField.getText());
            logArea.setText("Starting honeypot on port " + port + "...\n");
            executePythonScript("honeypot.py", 
                new String[]{"start", String.valueOf(port)}, 
                logArea);
            statusLabel.setText("Status: Running on port " + port);
            statusLabel.setForeground(Color.GREEN);
            
            // Read log file for updates
            new Thread(() -> {
                while (true) {
                    try {
                        Thread.sleep(1000);
                        File logFile = new File("honeypot_log.txt");
                        if (logFile.exists()) {
                            try (BufferedReader reader = new BufferedReader(new FileReader(logFile))) {
                                String line;
                                StringBuilder content = new StringBuilder();
                                while ((line = reader.readLine()) != null) {
                                    content.append(line).append("\n");
                                }
                                SwingUtilities.invokeLater(() -> {
                                    if (!content.toString().equals(logArea.getText())) {
                                        logArea.setText(content.toString());
                                    }
                                });
                            }
                        }
                    } catch (Exception ex) {
                        ex.printStackTrace();
                    }
                }
            }).start();
        });
        
        stopButton.addActionListener(e -> {
            Process p = runningProcesses.get("honeypot.py");
            if (p != null && p.isAlive()) {
                p.destroy();
                logArea.append("\n[!] Honeypot stopped\n");
                statusLabel.setText("Status: Stopped");
                statusLabel.setForeground(Color.RED);
            }
        });
        
        return panel;
    }
    
    private JPanel createNetworkTrackerPanel() {
        JPanel panel = new JPanel(new BorderLayout(10, 10));
        panel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        
        JButton startTrackingButton = new JButton("Start Network Tracking");
        JButton stopTrackingButton = new JButton("Stop Tracking");
        JButton viewLogsButton = new JButton("View Detection Logs");
        
        JPanel buttonPanel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        buttonPanel.add(startTrackingButton);
        buttonPanel.add(stopTrackingButton);
        buttonPanel.add(viewLogsButton);
        
        JTextArea trackerArea = new JTextArea(15, 50);
        trackerArea.setEditable(false);
        trackerArea.setFont(new Font("Monospaced", Font.PLAIN, 11));
        JScrollPane scrollPane = new JScrollPane(trackerArea);
        scrollPane.setBorder(BorderFactory.createTitledBorder("Network Scan Detection"));
        
        panel.add(buttonPanel, BorderLayout.NORTH);
        panel.add(scrollPane, BorderLayout.CENTER);
        
        startTrackingButton.addActionListener(e -> {
            trackerArea.setText("Starting network tracker...\n");
            executePythonScript("network_tracker.py", 
                new String[]{"start"}, 
                trackerArea);
        });
        
        stopTrackingButton.addActionListener(e -> {
            Process p = runningProcesses.get("network_tracker.py");
            if (p != null && p.isAlive()) {
                p.destroy();
                trackerArea.append("\n[!] Network tracker stopped by user.\n");
            }
        });
        
        viewLogsButton.addActionListener(e -> {
            try {
                Desktop.getDesktop().open(new File("network_tracker.log"));
            } catch (IOException ex) {
                trackerArea.append("Error opening log file: " + ex.getMessage() + "\n");
            }
        });
        
        return panel;
    }
    
    private JPanel createLogsPanel() {
        JPanel panel = new JPanel(new BorderLayout(10, 10));
        panel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        
        JTextArea logsArea = new JTextArea(20, 50);
        logsArea.setEditable(false);
        logsArea.setFont(new Font("Monospaced", Font.PLAIN, 11));
        JScrollPane scrollPane = new JScrollPane(logsArea);
        
        JPanel buttonPanel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        JButton refreshButton = new JButton("Refresh Logs");
        JButton exportButton = new JButton("Export Report");
        JButton clearButton = new JButton("Clear Logs");
        
        buttonPanel.add(refreshButton);
        buttonPanel.add(exportButton);
        buttonPanel.add(clearButton);
        
        panel.add(buttonPanel, BorderLayout.NORTH);
        panel.add(scrollPane, BorderLayout.CENTER);
        
        refreshButton.addActionListener(e -> {
            logsArea.setText("Loading system logs...\n");
            // Load logs from various files
            StringBuilder logs = new StringBuilder();
            String[] logFiles = {"honeypot_log.txt", "network_tracker.log", "virus_scan.log"};
            for (String logFile : logFiles) {
                File file = new File(logFile);
                if (file.exists()) {
                    logs.append("\n=== ").append(logFile).append(" ===\n");
                    try (BufferedReader reader = new BufferedReader(new FileReader(file))) {
                        String line;
                        while ((line = reader.readLine()) != null) {
                            logs.append(line).append("\n");
                        }
                    } catch (IOException ex) {
                        logs.append("Error reading: ").append(ex.getMessage()).append("\n");
                    }
                }
            }
            logsArea.setText(logs.toString());
        });
        
        exportButton.addActionListener(e -> {
            JFileChooser chooser = new JFileChooser();
            if (chooser.showSaveDialog(this) == JFileChooser.APPROVE_OPTION) {
                File file = chooser.getSelectedFile();
                try (PrintWriter writer = new PrintWriter(file)) {
                    writer.print(logsArea.getText());
                    JOptionPane.showMessageDialog(this, "Report exported successfully!");
                } catch (IOException ex) {
                    JOptionPane.showMessageDialog(this, "Error exporting: " + ex.getMessage());
                }
            }
        });
        
        clearButton.addActionListener(e -> {
            logsArea.setText("");
        });
        
        return panel;
    }
    
    private JPanel createStatusPanel() {
        JPanel panel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        panel.setBackground(new Color(240, 240, 240));
        
        JLabel statusLabel = new JLabel("🟢 System Protected | ");
        JLabel timeLabel = new JLabel();
        
        panel.add(statusLabel);
        panel.add(timeLabel);
        
        // Update time - Fixed Timer ambiguity
        clockTimer = new javax.swing.Timer(1000, e -> {
            timeLabel.setText(new Date().toString());
        });
        clockTimer.start();
        
        return panel;
    }
    
    private String buildNmapOptions(String scanType, boolean decoy, boolean fragment, 
                                     boolean randomize, String timing) {
        StringBuilder options = new StringBuilder();
        
        switch (scanType) {
            case "Quick Scan":
                options.append("-T4 -F");
                break;
            case "Full Port Scan":
                options.append("-p-");
                break;
            case "OS Detection":
                options.append("-O");
                break;
            case "Service Version":
                options.append("-sV");
                break;
            case "Stealth Scan":
                options.append("-sS");
                break;
            case "UDP Scan":
                options.append("-sU");
                break;
            case "Aggressive Scan":
                options.append("-A");
                break;
            case "Script Scan":
                options.append("-sC");
                break;
            case "Firewall Detection":
                options.append("-sA -Pn");
                break;
            case "Vulnerability Scan":
                options.append("--script vuln");
                break;
        }
        
        if (decoy) options.append(" -D RND:10");
        if (fragment) options.append(" -f");
        if (randomize) options.append(" --randomize-hosts");
        if (!timing.isEmpty()) options.append(" -").append(timing);
        
        return options.toString();
    }
    
    private void executePythonScript(String script, String[] args, JTextArea outputArea) {
        executePythonScript(script, args, outputArea, null);
    }
    
    private void executePythonScript(String script, String[] args, JTextArea outputArea, DefaultTableModel tableModel) {
        new Thread(() -> {
            try {
                String pythonCmd = (osType.toLowerCase().contains("windows")) ? "python" : "python3";
                String[] cmd = new String[args.length + 2];
                cmd[0] = pythonCmd;
                cmd[1] = "scripts/" + script;
                System.arraycopy(args, 0, cmd, 2, args.length);
                
                ProcessBuilder pb = new ProcessBuilder(cmd);
                pb.redirectErrorStream(true);
                Process process = pb.start();
                runningProcesses.put(script, process);
                
                BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream(), "UTF-8"));
                String line;
                while ((line = reader.readLine()) != null) {
                    final String finalLine = line;
                    SwingUtilities.invokeLater(() -> {
                        outputArea.append(finalLine + "\n");
                        outputArea.setCaretPosition(outputArea.getDocument().getLength());
                        
                        if (tableModel != null && finalLine.startsWith("PROC:")) {
                            // Parse process data: PROC:PID|NAME|CPU|MEM|STATUS
                            String[] parts = finalLine.substring(5).split("\\|");
                            if (parts.length >= 5) {
                                tableModel.addRow(new Object[]{parts[0], parts[1], parts[2], parts[3], parts[4], "Unknown"});
                            }
                        }
                    });
                }
                
                int exitCode = process.waitFor();
                SwingUtilities.invokeLater(() -> {
                    outputArea.append("\n[Process completed with exit code: " + exitCode + "]\n");
                    runningProcesses.remove(script);
                });
            } catch (Exception e) {
                SwingUtilities.invokeLater(() -> {
                    outputArea.append("[ERROR] " + e.getMessage() + "\n");
                });
                e.printStackTrace();
            }
        }).start();
    }
    
    private void startHoneypot() {
        // Honeypot will be started when user clicks start button
    }
    
    private void startNetworkTracker() {
        // Network tracker will be started when user clicks start button
    }
    
    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> {
            try {
                UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
            } catch (Exception e) {
                e.printStackTrace();
            }
            new CyberSecuritySuite();
        });
    }
}

// Setup Wizard Class
class SetupWizard extends JDialog {
    private static final long serialVersionUID = 1L;
    
    private String osType = "";
    private boolean nmapInstalled = false;
    private boolean completed = false;
    
    public SetupWizard(JFrame parent) {
        super(parent, "Setup Wizard - Cyber Security Suite", true);
        setSize(500, 400);
        setLocationRelativeTo(parent);
        
        JPanel mainPanel = new JPanel(new CardLayout());
        
        // Page 1: OS Selection
        JPanel osPanel = new JPanel(new GridBagLayout());
        osPanel.setBorder(BorderFactory.createEmptyBorder(20, 20, 20, 20));
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(10, 10, 10, 10);
        
        JLabel titleLabel = new JLabel("Cyber Security Suite Setup");
        titleLabel.setFont(new Font("Arial", Font.BOLD, 18));
        
        JLabel questionLabel = new JLabel("Select your operating system:");
        ButtonGroup osGroup = new ButtonGroup();
        JRadioButton windowsRadio = new JRadioButton("Windows");
        JRadioButton macRadio = new JRadioButton("macOS");
        JRadioButton linuxRadio = new JRadioButton("Linux");
        
        osGroup.add(windowsRadio);
        osGroup.add(macRadio);
        osGroup.add(linuxRadio);
        
        JButton nextButton1 = new JButton("Next");
        
        gbc.gridx = 0; gbc.gridy = 0; gbc.gridwidth = 2;
        osPanel.add(titleLabel, gbc);
        gbc.gridy = 1;
        osPanel.add(questionLabel, gbc);
        gbc.gridy = 2; gbc.gridwidth = 1;
        osPanel.add(windowsRadio, gbc);
        gbc.gridy = 3;
        osPanel.add(macRadio, gbc);
        gbc.gridy = 4;
        osPanel.add(linuxRadio, gbc);
        gbc.gridy = 5;
        osPanel.add(nextButton1, gbc);
        
        // Page 2: Nmap Installation
        JPanel nmapPanel = new JPanel(new GridBagLayout());
        nmapPanel.setBorder(BorderFactory.createEmptyBorder(20, 20, 20, 20));
        
        JLabel nmapQuestion = new JLabel("Do you have Nmap installed?");
        JRadioButton yesRadio = new JRadioButton("Yes");
        JRadioButton noRadio = new JRadioButton("No");
        ButtonGroup nmapGroup = new ButtonGroup();
        nmapGroup.add(yesRadio);
        nmapGroup.add(noRadio);
        
        JButton installButton = new JButton("Install Nmap");
        JButton nextButton2 = new JButton("Next");
        JButton backButton2 = new JButton("Back");
        
        gbc.gridx = 0; gbc.gridy = 0;
        nmapPanel.add(nmapQuestion, gbc);
        gbc.gridy = 1;
        nmapPanel.add(yesRadio, gbc);
        gbc.gridy = 2;
        nmapPanel.add(noRadio, gbc);
        gbc.gridy = 3;
        nmapPanel.add(installButton, gbc);
        gbc.gridy = 4;
        nmapPanel.add(nextButton2, gbc);
        gbc.gridx = 1;
        nmapPanel.add(backButton2, gbc);
        
        // Page 3: Completion
        JPanel completePanel = new JPanel(new GridBagLayout());
        completePanel.setBorder(BorderFactory.createEmptyBorder(20, 20, 20, 20));
        
        JLabel completeLabel = new JLabel("Setup Complete!");
        completeLabel.setFont(new Font("Arial", Font.BOLD, 18));
        JLabel readyLabel = new JLabel("Cyber Security Suite is ready to use.");
        JButton finishButton = new JButton("Finish");
        
        gbc.gridx = 0; gbc.gridy = 0;
        completePanel.add(completeLabel, gbc);
        gbc.gridy = 1;
        completePanel.add(readyLabel, gbc);
        gbc.gridy = 2;
        completePanel.add(finishButton, gbc);
        
        CardLayout cardLayout = (CardLayout) mainPanel.getLayout();
        mainPanel.add(osPanel, "os");
        mainPanel.add(nmapPanel, "nmap");
        mainPanel.add(completePanel, "complete");
        
        nextButton1.addActionListener(e -> {
            if (windowsRadio.isSelected()) osType = "Windows";
            else if (macRadio.isSelected()) osType = "macOS";
            else if (linuxRadio.isSelected()) osType = "Linux";
            else {
                JOptionPane.showMessageDialog(this, "Please select your OS!");
                return;
            }
            cardLayout.next(mainPanel);
        });
        
        nextButton2.addActionListener(e -> {
            nmapInstalled = yesRadio.isSelected();
            cardLayout.next(mainPanel);
        });
        
        backButton2.addActionListener(e -> {
            cardLayout.previous(mainPanel);
        });
        
        installButton.addActionListener(e -> {
            try {
                if (osType.equals("Windows")) {
                    Desktop.getDesktop().open(new File("installers/nmap_installer.bat"));
                } else if (osType.equals("macOS")) {
                    Runtime.getRuntime().exec(new String[]{"chmod", "+x", "installers/nmap_installer.sh"});
                    Runtime.getRuntime().exec(new String[]{"installers/nmap_installer.sh"});
                } else if (osType.equals("Linux")) {
                    Runtime.getRuntime().exec(new String[]{"installers/nmap_installer.sh"});
                }
            } catch (IOException ex) {
                JOptionPane.showMessageDialog(this, "Error launching installer: " + ex.getMessage());
            }
        });
        
        finishButton.addActionListener(e -> {
            completed = true;
            dispose();
        });
        
        setContentPane(mainPanel);
        setDefaultCloseOperation(JDialog.DISPOSE_ON_CLOSE);
    }
    
    public String getOsType() {
        return osType;
    }
    
    public boolean isNmapInstalled() {
        return nmapInstalled;
    }
    
    public boolean isCompleted() {
        return completed;
    }
}
