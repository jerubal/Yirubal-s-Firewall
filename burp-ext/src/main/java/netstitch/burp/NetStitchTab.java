package netstitch.burp;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.SwingUtilities;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridLayout;
import java.io.IOException;
import java.nio.file.Path;
import java.util.function.Consumer;

/**
 * Lightweight Swing tab registered via Montoya UserInterface.registerSuiteTab (v0.3.0).
 *
 * <p>Displays bridge status, handoff counters, recent events, and secret-free FR-9 session metadata.
 */
public final class NetStitchTab extends JPanel {
    private final JLabel stateBadge = new JLabel("OFFLINE");
    private final JLabel urlLabel = new JLabel();
    private final JLabel lastPollLabel = new JLabel("Last poll: never");
    private final JButton pauseButton = new JButton("Pause Polling");

    private final JLabel leasedValue = metricLabel();
    private final JLabel ackedValue = metricLabel();
    private final JLabel failedValue = metricLabel();
    private final JLabel redirectValue = metricLabel();
    private final JLabel sessionReplayValue = metricLabel();

    private final JLabel sessionSummaryLabel = new JLabel("Session profile: None loaded");
    private final DefaultTableModel tableModel;

    public NetStitchTab(
            ExtensionStatus status,
            Consumer<SessionProfile> onSessionChanged) {
        super(new BorderLayout(8, 8));
        setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        // Top controls bar
        JPanel topBar = new JPanel(new BorderLayout(8, 4));
        JPanel leftStatus = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 2));
        stateBadge.setFont(stateBadge.getFont().deriveFont(Font.BOLD));
        leftStatus.add(new JLabel("NetStitch Bridge:"));
        leftStatus.add(stateBadge);
        leftStatus.add(urlLabel);
        leftStatus.add(lastPollLabel);

        JPanel rightControls = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 2));
        pauseButton.addActionListener(e -> {
            boolean nextPaused = !status.isPaused();
            status.setPaused(nextPaused);
            refresh(status.snapshot());
        });
        JButton clearLogButton = new JButton("Clear Log");
        clearLogButton.addActionListener(e -> {
            status.clearEvents();
            refresh(status.snapshot());
        });
        rightControls.add(pauseButton);
        rightControls.add(clearLogButton);
        topBar.add(leftStatus, BorderLayout.WEST);
        topBar.add(rightControls, BorderLayout.EAST);

        // Metrics + session row
        JPanel headerStack = new JPanel(new BorderLayout(6, 6));
        headerStack.add(topBar, BorderLayout.NORTH);

        JPanel metrics = new JPanel(new GridLayout(1, 5, 8, 4));
        metrics.setBorder(BorderFactory.createTitledBorder("Handoff Metrics"));
        metrics.add(metricBox("Leased", leasedValue));
        metrics.add(metricBox("Acked", ackedValue));
        metrics.add(metricBox("Failed", failedValue));
        metrics.add(metricBox("Redirects Observed", redirectValue));
        metrics.add(metricBox("Session Replays", sessionReplayValue));
        headerStack.add(metrics, BorderLayout.CENTER);

        JPanel sessionPanel = new JPanel(new BorderLayout(8, 4));
        sessionPanel.setBorder(BorderFactory.createTitledBorder("FR-9 Session Profile (metadata only — secrets stay in memory)"));
        sessionPanel.add(sessionSummaryLabel, BorderLayout.CENTER);
        JPanel sessionButtons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 2));
        JButton loadSessionButton = new JButton("Load Session JSON...");
        loadSessionButton.addActionListener(e -> {
            JFileChooser chooser = new JFileChooser();
            chooser.setDialogTitle("Select NetStitch FR-9 Session Profile JSON");
            if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
                Path selected = chooser.getSelectedFile().toPath();
                try {
                    SessionProfile loaded = SessionProfile.loadFromFile(selected);
                    onSessionChanged.accept(loaded);
                    status.setSessionProfile(loaded);
                } catch (IOException | RuntimeException ex) {
                    status.recordInfo("ERROR", "Failed to load session JSON: " + ex.getClass().getSimpleName());
                }
                refresh(status.snapshot());
            }
        });
        JButton clearSessionButton = new JButton("Clear Session");
        clearSessionButton.addActionListener(e -> {
            onSessionChanged.accept(null);
            status.setSessionProfile(null);
            refresh(status.snapshot());
        });
        sessionButtons.add(loadSessionButton);
        sessionButtons.add(clearSessionButton);
        sessionPanel.add(sessionButtons, BorderLayout.EAST);
        headerStack.add(sessionPanel, BorderLayout.SOUTH);

        add(headerStack, BorderLayout.NORTH);

        // Activity table
        tableModel = new DefaultTableModel(new Object[]{"Time (UTC)", "Kind", "Detail"}, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };
        JTable table = new JTable(tableModel);
        table.getColumnModel().getColumn(0).setPreferredWidth(160);
        table.getColumnModel().getColumn(1).setPreferredWidth(120);
        table.getColumnModel().getColumn(2).setPreferredWidth(620);
        JScrollPane scroll = new JScrollPane(table);
        scroll.setBorder(BorderFactory.createTitledBorder("Recent Activity"));
        add(scroll, BorderLayout.CENTER);

        refresh(status.snapshot());
    }

    public void refresh(ExtensionStatus.Snapshot snap) {
        Runnable apply = () -> {
            stateBadge.setText(snap.stateLabel());
            if ("CONNECTED".equals(snap.stateLabel())) {
                stateBadge.setForeground(new Color(0x1B, 0x7F, 0x3B));
            } else if ("PAUSED".equals(snap.stateLabel())) {
                stateBadge.setForeground(new Color(0xB4, 0x69, 0x0E));
            } else {
                stateBadge.setForeground(new Color(0xB4, 0x23, 0x18));
            }
            urlLabel.setText(snap.bridgeUrl());
            lastPollLabel.setText("Last poll: " + snap.lastPollUtc());
            pauseButton.setText(snap.paused() ? "Resume Polling" : "Pause Polling");

            leasedValue.setText(Long.toString(snap.leasedTotal()));
            ackedValue.setText(Long.toString(snap.ackedTotal()));
            failedValue.setText(Long.toString(snap.failedTotal()));
            redirectValue.setText(Long.toString(snap.redirectsObserved()));
            sessionReplayValue.setText(Long.toString(snap.sessionReplays()));
            sessionSummaryLabel.setText("Session profile: " + snap.sessionSummary());

            tableModel.setRowCount(0);
            for (ExtensionStatus.EventEntry ev : snap.events()) {
                tableModel.addRow(new Object[]{ev.timestampUtc(), ev.kind(), ev.detail()});
            }
        };
        if (SwingUtilities.isEventDispatchThread()) {
            apply.run();
        } else {
            SwingUtilities.invokeLater(apply);
        }
    }

    private static JLabel metricLabel() {
        JLabel lbl = new JLabel("0", JLabel.CENTER);
        lbl.setFont(lbl.getFont().deriveFont(Font.BOLD, 16f));
        return lbl;
    }

    private static JPanel metricBox(String title, JLabel value) {
        JPanel box = new JPanel(new BorderLayout(2, 2));
        box.setBorder(BorderFactory.createEmptyBorder(4, 6, 4, 6));
        box.add(value, BorderLayout.CENTER);
        JLabel caption = new JLabel(title, JLabel.CENTER);
        box.add(caption, BorderLayout.SOUTH);
        return box;
    }
}
