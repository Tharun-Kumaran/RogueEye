package com.rogueeye;

import javafx.animation.KeyFrame;
import javafx.animation.Timeline;
import javafx.application.Application;
import javafx.application.Platform;
import javafx.beans.binding.Bindings;
import javafx.beans.property.SimpleIntegerProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Orientation;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.Scene;
import javafx.scene.chart.BarChart;
import javafx.scene.chart.CategoryAxis;
import javafx.scene.chart.LineChart;
import javafx.scene.chart.NumberAxis;
import javafx.scene.chart.PieChart;
import javafx.scene.chart.XYChart;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.ListCell;
import javafx.scene.control.ListView;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.SelectionMode;
import javafx.scene.control.Separator;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.ColumnConstraints;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import javafx.scene.shape.Circle;
import javafx.stage.Stage;
import javafx.util.Duration;

import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

public class RogueEyeApp extends Application {

    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("HH:mm:ss");

    private static final Path THEME_PREF_FILE = Path.of("ui_theme.txt");

    private static final double COMPACT_BREAKPOINT = 880.0;
    private static final double MOBILE_BREAKPOINT = 560.0;

    // Semantic dot/accent colors legible in both Dark and Light themes
    private static final String ACCENT_BRAND = "#0D9488";
    private static final String ACCENT_OK = "#10B981";
    private static final String ACCENT_WARN = "#F59E0B";
    private static final String ACCENT_DANGER = "#EF4444";
    private static final String ACCENT_MUTED = "#6B7280";

    private static final String DARK_CSS_URI = buildStylesheetDataUri(true);
    private static final String LIGHT_CSS_URI = buildStylesheetDataUri(false);

    // Backend services
    private DetectionEngine detectionEngine;
    private APHistory apHistory;
    private DatabaseStorage databaseStorage;
    private ObservationCoordinator coordinator;
    private RogueEyeServer httpServer;
    private Esp32SerialService serialService;
    private WifiProtectionService protectionService;
    private EndpointFleetManager fleetManager;

    private final ExecutorService bgExecutor = Executors.newVirtualThreadPerTaskExecutor();
    private final AtomicBoolean refreshInFlight = new AtomicBoolean(false);
    private final ConcurrentLinkedQueue<String> pendingSerialLines = new ConcurrentLinkedQueue<>();
    private volatile boolean dataDirty = true;
    private int activeViewIndex = 0;
    private int tickCounter = 0;

    // Cached chart snapshot for lazy rendering when Analytics tab is opened
    private long cachedTrusted = 0;
    private long cachedNormal = 0;
    private long cachedSuspicious = 0;
    private long cachedTest = 0;
    private Map<Integer, Long> cachedChannels = Collections.emptyMap();
    private List<Map<String, Object>> cachedRecentObs = Collections.emptyList();

    // Theme state
    private Scene mainScene;
    private boolean darkMode = true;
    private Button btnThemeToggle;

    // Navigation & responsive containers
    private final StackPane viewStack = new StackPane();
    private Button navMonitorBtn;
    private Button navDevicesBtn;
    private Button navTrustedBtn;
    private Button navAnalyticsBtn;
    private Button navSerialBtn;

    private Node monitorView;
    private Node devicesView;
    private Node trustedView;
    private Node analyticsView;
    private Node serialView;

    private final ObservableList<FleetDeviceRow> fleetRows =
            FXCollections.observableArrayList();
    private TableView<FleetDeviceRow> tblFleetDevices;
    private TextField txtClientCommand;
    private Label lblFleetSummary;

    private final StackPane topFocalContainer = new StackPane();
    private VBox hostHeroCard;
    private VBox summaryTelemetryCard;

    // Evil Twin Demonstration & Collision Summary labels
    private Label lblDemoCollisionSsid;
    private Label lblDemoTrustedBssid;
    private Label lblDemoRogueBssid;
    private Label lblDemoEncryption;
    private Label lblDemoThreatPriority;
    private Label lblDemoEndpoint;
    private Label lblDemoTimestamp;
    private Label lblDemoDisconnectStatus;
    private Label lblDemoPortalEvent;

    private final StackPane mainWorkspaceContainer = new StackPane();
    private VBox observationsPanel;
    private VBox eventsPanel;

    private final StackPane trustedSplitContainer = new StackPane();
    private VBox trustedLeftPanel;
    private VBox trustedRightPanel;

    private final StackPane chartsTopContainer = new StackPane();
    private VBox pieCard;
    private VBox barCard;

    private int currentLayoutTier = -1;

    // Header status indicators
    private Circle dotHttp;
    private Label lblHttpStatus;
    private Circle dotMysql;
    private Label lblMysqlStatus;
    private Circle dotEsp;
    private Label lblEspStatus;
    private ComboBox<String> cmbSerialPorts;

    // Host interface hero controls
    private Region hostAccentStrip;
    private Label lblHostVerdictTag;
    private Label lblHostSsidHeadline;
    private Label lblHostBssidMeta;
    private Label lblHostDetailCopy;
    private Button btnToggleGuard;
    private Button btnToggleHostScan;

    // Asymmetric telemetry summary labels
    private Label valTotalObs;
    private Label valObsBreakdown;
    private Label valLastUpdated;
    private Label valUniqueAps;
    private Label valTrustedObs;
    private Label valSuspiciousObs;
    private Label valPreventedEvents;

    // Tables & lists
    private final ObservableList<ObservationRow> observationRows =
            FXCollections.observableArrayList();
    private TableView<ObservationRow> tblObservations;
    private TableColumn<ObservationRow, String> colTime;
    private TableColumn<ObservationRow, Number> colChannel;
    private TableColumn<ObservationRow, String> colSource;

    private final ObservableList<SecurityEventItem> eventItems =
            FXCollections.observableArrayList();
    private ListView<SecurityEventItem> lstEvents;

    private final ObservableList<DetectionEngine.TrustedProfile> trustedProfileRows =
            FXCollections.observableArrayList();
    private TableView<DetectionEngine.TrustedProfile> tblTrustedProfiles;

    // Analytics charts
    private PieChart pieClassifications;
    private BarChart<String, Number> barChannels;
    private LineChart<String, Number> lineRssi;

    // ESP32 serial view
    private TextArea txtSerialConsole;
    private Label lblHardwareServerUrl;
    private Label lblHardwareStats;

    private Timeline autoRefreshTimeline;

    @Override
    public void start(Stage stage) {
        loadSavedThemePreference();
        initializeServices();

        BorderPane shell = new BorderPane();
        shell.getStyleClass().add("app-shell");
        shell.setTop(buildTopBar());

        monitorView = buildMonitorView();
        devicesView = buildDevicesView();
        trustedView = buildTrustedNetworksView();
        analyticsView = buildAnalyticsView();
        serialView = buildSerialView();

        viewStack.getChildren().addAll(monitorView, devicesView, trustedView, analyticsView, serialView);
        switchView(0);

        ScrollPane mainScroll = new ScrollPane(viewStack);
        mainScroll.setFitToWidth(true);
        mainScroll.setFitToHeight(true);
        mainScroll.getStyleClass().add("edge-scroll");
        shell.setCenter(mainScroll);

        mainScene = new Scene(shell, 1380, 860);
        applyThemeStylesheet();

        stage.setTitle("RogueEye");
        stage.setMinWidth(375);
        stage.setMinHeight(540);
        stage.setScene(mainScene);
        stage.setOnCloseRequest(e -> shutdownAll());

        mainScene.widthProperty().addListener((obs, oldW, newW) ->
                applyResponsiveLayout(newW.doubleValue()));
        applyResponsiveLayout(mainScene.getWidth());

        stage.show();
        Platform.runLater(() -> {
            stage.setIconified(false);
            stage.toFront();
            stage.requestFocus();
        });

        startBackgroundServices();
    }

    private void loadSavedThemePreference() {
        try {
            if (Files.exists(THEME_PREF_FILE)) {
                String saved = Files.readString(THEME_PREF_FILE, StandardCharsets.UTF_8).trim();
                darkMode = !"light".equalsIgnoreCase(saved);
            }
        } catch (IOException ignored) {
            darkMode = true;
        }
    }

    private void toggleTheme() {
        darkMode = !darkMode;
        applyThemeStylesheet();
        try {
            Files.writeString(THEME_PREF_FILE, darkMode ? "dark" : "light", StandardCharsets.UTF_8);
        } catch (IOException ignored) {
        }
    }

    private void applyThemeStylesheet() {
        if (mainScene == null) {
            return;
        }
        mainScene.getStylesheets().setAll(darkMode ? DARK_CSS_URI : LIGHT_CSS_URI);
        if (btnThemeToggle != null) {
            btnThemeToggle.setText(darkMode ? "Light mode" : "Dark mode");
        }
        if (tblObservations != null) {
            tblObservations.refresh();
        }
        if (lstEvents != null) {
            lstEvents.refresh();
        }
        if (tblTrustedProfiles != null) {
            tblTrustedProfiles.refresh();
        }
        if (tblFleetDevices != null) {
            tblFleetDevices.refresh();
        }
    }

    private void initializeServices() {
        detectionEngine = new DetectionEngine();
        apHistory = new APHistory();
        databaseStorage = new DatabaseStorage();
        coordinator = new ObservationCoordinator(detectionEngine, apHistory, databaseStorage);
        protectionService = new WifiProtectionService(coordinator);
        coordinator.setProtectionService(protectionService);
        fleetManager = new EndpointFleetManager();
        httpServer = new RogueEyeServer(coordinator, fleetManager, protectionService);
        serialService = new Esp32SerialService(coordinator);
        serialService.setRuleSupplier(detectionEngine::getTrustedProfiles);
        httpServer.setSerialService(serialService);
    }

    private void startBackgroundServices() {
        bgExecutor.submit(() -> {
            try {
                httpServer.start();
                Platform.runLater(() -> {
                    String ip = detectPrimaryLanIp();
                    dotHttp.setFill(Color.web(ACCENT_OK));
                    lblHttpStatus.setText("HTTP :8080 · " + ip);
                    lblHardwareServerUrl.setText("http://" + ip + ":8080/scan");
                    if (txtClientCommand != null) {
                        txtClientCommand.setText("http://" + ip + ":8080/connect");
                    }
                });
            } catch (Exception ex) {
                Platform.runLater(() -> {
                    dotHttp.setFill(Color.web(ACCENT_DANGER));
                    lblHttpStatus.setText("HTTP :8080 busy");
                });
            }
        });

        coordinator.addListener(processed -> dataDirty = true);

        serialService.addLogListener(this::enqueueSerialLine);
        serialService.addStatusListener(() -> Platform.runLater(this::updateEsp32UiStatus));

        refreshSerialPortDropdown();
        bgExecutor.submit(() -> {
            String autoPort = serialService.autoDetectEsp32Port();
            if (autoPort != null) {
                serialService.connect(autoPort);
            }
        });

        protectionService.addStatusListener(status ->
                Platform.runLater(() -> updateHostHeroCard(status)));
        protectionService.addPreventionListener(alert -> {
            dataDirty = true;
            Platform.runLater(this::refreshAllDataAsync);
        });
        protectionService.start();

        refreshTrustedProfilesTable();
        refreshAllDataAsync();

        // Single-cadence UI timer: flushes batched serial lines every 1s & coalesces DB refreshes every 2-4s
        autoRefreshTimeline = new Timeline(new KeyFrame(Duration.seconds(1), e -> {
            flushSerialLogBatch();
            tickCounter++;
            if ((dataDirty && tickCounter % 2 == 0) || tickCounter % 5 == 0) {
                dataDirty = false;
                refreshAllDataAsync();
            }
        }));
        autoRefreshTimeline.setCycleCount(Timeline.INDEFINITE);
        autoRefreshTimeline.play();
    }

    // ==========================================
    // TOP NAVIGATION & CONNECTION BAR
    // ==========================================

    private VBox buildTopBar() {
        FlowPane bar = new FlowPane(16, 10);
        bar.setAlignment(Pos.CENTER_LEFT);
        bar.setPadding(new Insets(12, 20, 12, 20));
        bar.getStyleClass().add("top-bar");

        Label wordmark = new Label("RogueEye");
        wordmark.getStyleClass().add("brand-wordmark");

        Label versionTag = new Label("Wi-Fi BSSID Monitor");
        versionTag.getStyleClass().add("brand-subtitle");

        HBox brandGroup = new HBox(10, wordmark, versionTag);
        brandGroup.setAlignment(Pos.BASELINE_LEFT);

        navMonitorBtn = makeNavButton("Monitor", 0);
        navDevicesBtn = makeNavButton("Devices", 1);
        navTrustedBtn = makeNavButton("Trusted Networks", 2);
        navAnalyticsBtn = makeNavButton("Analytics", 3);
        navSerialBtn = makeNavButton("ESP32 Serial", 4);

        FlowPane navGroup = new FlowPane(4, 4,
                navMonitorBtn, navDevicesBtn, navTrustedBtn, navAnalyticsBtn, navSerialBtn);
        navGroup.getStyleClass().add("nav-segmented");
        navGroup.setAlignment(Pos.CENTER_LEFT);

        dotHttp = new Circle(3.5, Color.web(ACCENT_WARN));
        lblHttpStatus = new Label("HTTP starting");
        lblHttpStatus.getStyleClass().add("mono-status");
        HBox httpChip = makeStatusIndicator(dotHttp, lblHttpStatus);

        dotMysql = new Circle(3.5, Color.web(ACCENT_WARN));
        lblMysqlStatus = new Label("MySQL connecting");
        lblMysqlStatus.getStyleClass().add("mono-status");
        HBox mysqlChip = makeStatusIndicator(dotMysql, lblMysqlStatus);

        dotEsp = new Circle(3.5, Color.web(ACCENT_MUTED));
        lblEspStatus = new Label("USB standby");
        lblEspStatus.getStyleClass().add("mono-status");
        HBox espChip = makeStatusIndicator(dotEsp, lblEspStatus);

        cmbSerialPorts = new ComboBox<>();
        cmbSerialPorts.setPrefWidth(160);
        cmbSerialPorts.setPromptText("COM port");

        Button btnConnectUsb = new Button("Connect");
        btnConnectUsb.getStyleClass().add("btn-neutral");
        btnConnectUsb.setOnAction(e -> {
            String selected = cmbSerialPorts.getValue();
            if (selected == null || selected.isBlank()) {
                refreshSerialPortDropdown();
                selected = cmbSerialPorts.getValue();
            }
            String target = selected;
            bgExecutor.submit(() -> serialService.connect(target));
        });

        Button btnRefresh = new Button("Refresh");
        btnRefresh.getStyleClass().add("btn-neutral");
        btnRefresh.setOnAction(e -> {
            refreshSerialPortDropdown();
            refreshAllDataAsync();
        });

        btnThemeToggle = new Button(darkMode ? "Light mode" : "Dark mode");
        btnThemeToggle.getStyleClass().add("btn-neutral");
        btnThemeToggle.setOnAction(e -> toggleTheme());

        FlowPane controlsGroup = new FlowPane(8, 6,
                httpChip, mysqlChip, espChip, cmbSerialPorts, btnConnectUsb, btnRefresh, btnThemeToggle);
        controlsGroup.setAlignment(Pos.CENTER_LEFT);

        bar.getChildren().addAll(brandGroup, navGroup, controlsGroup);

        Region bottomHairline = new Region();
        bottomHairline.getStyleClass().add("hairline-divider");
        bottomHairline.setMinHeight(1);
        bottomHairline.setMaxHeight(1);

        return new VBox(bar, bottomHairline);
    }

    private Button makeNavButton(String label, int index) {
        Button b = new Button(label);
        b.getStyleClass().add("nav-item");
        b.setOnAction(e -> switchView(index));
        return b;
    }

    private void switchView(int index) {
        this.activeViewIndex = index;
        Node[] views = {monitorView, devicesView, trustedView, analyticsView, serialView};
        Button[] btns = {navMonitorBtn, navDevicesBtn, navTrustedBtn, navAnalyticsBtn, navSerialBtn};

        for (int i = 0; i < views.length; i++) {
            if (views[i] != null) {
                views[i].setVisible(i == index);
                views[i].setManaged(i == index);
            }
            if (btns[i] != null) {
                btns[i].getStyleClass().remove("nav-item-active");
                if (i == index) {
                    btns[i].getStyleClass().add("nav-item-active");
                }
            }
        }

        if (index == 3 && pieClassifications != null) {
            updateCharts(cachedTrusted, cachedNormal, cachedSuspicious, cachedTest, cachedChannels, cachedRecentObs);
        }
    }

    // ==========================================
    // VIEW 1: PRIMARY MONITOR WORKSPACE
    // ==========================================

    private Node buildMonitorView() {
        VBox page = new VBox(16);
        page.setPadding(new Insets(20));

        hostHeroCard = buildHostInterfaceHeroCard();
        summaryTelemetryCard = buildAsymmetricSummaryCard();
        VBox demoCollisionCard = buildDemoCollisionCard();

        observationsPanel = buildObservationsPanel();
        eventsPanel = buildEventsPanel();
        VBox.setVgrow(mainWorkspaceContainer, Priority.ALWAYS);

        page.getChildren().addAll(topFocalContainer, demoCollisionCard, mainWorkspaceContainer);
        return page;
    }

    private VBox buildDemoCollisionCard() {
        VBox card = new VBox(10);
        card.getStyleClass().add("surface-card");
        card.setPadding(new Insets(14, 18, 14, 18));

        Label eyebrow = new Label("EVIL TWIN COLLISION & DEMONSTRATION STATUS");
        eyebrow.getStyleClass().add("eyebrow-label");

        lblDemoThreatPriority = new Label("NONE");
        lblDemoThreatPriority.getStyleClass().addAll("status-tag", "tag-neutral");

        HBox hdr = new HBox(10, eyebrow, lblDemoThreatPriority);
        hdr.setAlignment(Pos.CENTER_LEFT);

        lblDemoCollisionSsid = new Label("No active SSID collision");
        lblDemoTrustedBssid = new Label("—");
        lblDemoRogueBssid = new Label("—");
        lblDemoEncryption = new Label("—");
        lblDemoEndpoint = new Label("—");
        lblDemoTimestamp = new Label("—");
        lblDemoDisconnectStatus = new Label("Auto-disconnect ARMED");
        lblDemoPortalEvent = new Label("None yet (User-submitted HTTP test event — NOT ESP32-detected)");

        for (Label l : List.of(lblDemoCollisionSsid, lblDemoTrustedBssid, lblDemoRogueBssid,
                lblDemoEncryption, lblDemoEndpoint, lblDemoTimestamp, lblDemoDisconnectStatus, lblDemoPortalEvent)) {
            l.getStyleClass().add("mono-detail");
            l.setWrapText(true);
        }

        GridPane grid = new GridPane();
        grid.setHgap(18);
        grid.setVgap(6);

        grid.add(makeDemoKeyLabel("SSID Collision"), 0, 0);
        grid.add(lblDemoCollisionSsid, 1, 0);
        grid.add(makeDemoKeyLabel("Trusted AP BSSID"), 2, 0);
        grid.add(lblDemoTrustedBssid, 3, 0);

        grid.add(makeDemoKeyLabel("Newly Detected BSSID"), 0, 1);
        grid.add(lblDemoRogueBssid, 1, 1);
        grid.add(makeDemoKeyLabel("Encryption"), 2, 1);
        grid.add(lblDemoEncryption, 3, 1);

        grid.add(makeDemoKeyLabel("Connected Endpoint"), 0, 2);
        grid.add(lblDemoEndpoint, 1, 2);
        grid.add(makeDemoKeyLabel("Detection Timestamp"), 2, 2);
        grid.add(lblDemoTimestamp, 3, 2);

        grid.add(makeDemoKeyLabel("Auto-Disconnect Status"), 0, 3);
        grid.add(lblDemoDisconnectStatus, 1, 3, 3, 1);

        grid.add(makeDemoKeyLabel("HTTP Mock Portal (User Test)"), 0, 4);
        grid.add(lblDemoPortalEvent, 1, 4, 3, 1);

        card.getChildren().addAll(hdr, grid);
        return card;
    }

    private Label makeDemoKeyLabel(String text) {
        Label l = new Label(text + ":");
        l.getStyleClass().add("muted-copy");
        l.setMinWidth(165);
        return l;
    }

    private VBox buildHostInterfaceHeroCard() {
        HBox cardInner = new HBox(0);
        cardInner.getStyleClass().add("surface-card");

        hostAccentStrip = new Region();
        hostAccentStrip.setMinWidth(3);
        hostAccentStrip.setMaxWidth(3);
        hostAccentStrip.setStyle("-fx-background-color: " + ACCENT_MUTED + "; -fx-background-radius: 8 0 0 8;");

        VBox body = new VBox(12);
        body.setPadding(new Insets(16, 18, 16, 18));
        HBox.setHgrow(body, Priority.ALWAYS);

        Label eyebrow = new Label("THIS LAPTOP'S WI-FI INTERFACE");
        eyebrow.getStyleClass().add("eyebrow-label");

        lblHostVerdictTag = new Label("Checking");
        lblHostVerdictTag.getStyleClass().addAll("status-tag", "tag-neutral");

        FlowPane topMeta = new FlowPane(10, 6, eyebrow, lblHostVerdictTag);
        topMeta.setAlignment(Pos.CENTER_LEFT);

        lblHostSsidHeadline = new Label("Inspecting wireless adapter...");
        lblHostSsidHeadline.getStyleClass().add("hero-heading");
        lblHostSsidHeadline.setWrapText(true);

        lblHostBssidMeta = new Label("BSSID —  ·  Channel —  ·  Signal —");
        lblHostBssidMeta.getStyleClass().add("mono-detail");
        lblHostBssidMeta.setWrapText(true);

        lblHostDetailCopy = new Label(
                "Checks the connected access point BSSID every 1.5 seconds against your trusted network list.");
        lblHostDetailCopy.getStyleClass().add("muted-copy");
        lblHostDetailCopy.setWrapText(true);

        VBox readoutGroup = new VBox(4, lblHostSsidHeadline, lblHostBssidMeta, lblHostDetailCopy);

        Button btnTrustCurrent = new Button("Trust current Wi-Fi");
        btnTrustCurrent.getStyleClass().add("btn-brand");
        btnTrustCurrent.setOnAction(e -> trustCurrentHostWifi());

        btnToggleGuard = new Button("Auto-disconnect: On");
        btnToggleGuard.getStyleClass().add("btn-neutral-active");
        btnToggleGuard.setOnAction(e -> {
            boolean next = !protectionService.isActiveGuardEnabled();
            protectionService.setActiveGuardEnabled(next);
            fleetManager.incrementPolicyVersion();
            syncGuardToggleState();
        });

        btnToggleHostScan = new Button("Host scan: Off");
        btnToggleHostScan.getStyleClass().add("btn-neutral");
        btnToggleHostScan.setOnAction(e -> {
            boolean next = !protectionService.isDualBandHostScanEnabled();
            protectionService.setDualBandHostScanEnabled(next);
            btnToggleHostScan.setText(next ? "Host scan: On (2.4/5 GHz)" : "Host scan: Off");
            btnToggleHostScan.getStyleClass().removeAll("btn-neutral", "btn-neutral-active");
            btnToggleHostScan.getStyleClass().add(next ? "btn-neutral-active" : "btn-neutral");
        });

        Button btnScanNow = new Button("Scan airspace");
        btnScanNow.getStyleClass().add("btn-neutral");
        btnScanNow.setOnAction(e -> bgExecutor.submit(() -> {
            protectionService.scanNearbyViaWindowsAdapter();
            Platform.runLater(this::refreshAllDataAsync);
        }));

        Button btnDisconnect = new Button("Disconnect This PC");
        btnDisconnect.getStyleClass().add("btn-subtle-danger");
        btnDisconnect.setOnAction(e -> bgExecutor.submit(() ->
                protectionService.disconnectHostWifiNow("Manual disconnect from RogueEye")));

        FlowPane actions = new FlowPane(8, 8,
                btnTrustCurrent, btnToggleGuard, btnToggleHostScan, btnScanNow, btnDisconnect);
        actions.setAlignment(Pos.CENTER_LEFT);

        body.getChildren().addAll(topMeta, readoutGroup, actions);
        cardInner.getChildren().addAll(hostAccentStrip, body);

        VBox wrapper = new VBox(cardInner);
        VBox.setVgrow(cardInner, Priority.ALWAYS);
        return wrapper;
    }

    private VBox buildAsymmetricSummaryCard() {
        VBox card = new VBox(14);
        card.getStyleClass().add("surface-card");
        card.setPadding(new Insets(16, 18, 16, 18));

        Label eyebrow = new Label("DATABASE SUMMARY");
        eyebrow.getStyleClass().add("eyebrow-label");

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        valLastUpdated = new Label("Updated —");
        valLastUpdated.getStyleClass().add("mono-muted");

        HBox headerRow = new HBox(8, eyebrow, spacer, valLastUpdated);
        headerRow.setAlignment(Pos.CENTER_LEFT);

        valTotalObs = new Label("—");
        valTotalObs.getStyleClass().add("primary-kpi-number");

        Label obsUnit = new Label("observations stored");
        obsUnit.getStyleClass().add("kpi-unit");

        HBox mainFigureRow = new HBox(8, valTotalObs, obsUnit);
        mainFigureRow.setAlignment(Pos.BASELINE_LEFT);

        valObsBreakdown = new Label("— real radio  ·  — test");
        valObsBreakdown.getStyleClass().add("mono-muted");

        VBox heroStat = new VBox(2, mainFigureRow, valObsBreakdown);

        Separator sep = new Separator(Orientation.HORIZONTAL);

        valUniqueAps = new Label("—");
        valTrustedObs = new Label("—");
        valSuspiciousObs = new Label("—");
        valPreventedEvents = new Label("—");

        FlowPane compactStats = new FlowPane(22, 10,
                makeInlineStat("Access points", valUniqueAps, "kpi-inline-neutral"),
                makeInlineStat("Trusted", valTrustedObs, "kpi-inline-ok"),
                makeInlineStat("Warnings", valSuspiciousObs, "kpi-inline-danger"),
                makeInlineStat("Blocked", valPreventedEvents, "kpi-inline-brand")
        );

        card.getChildren().addAll(headerRow, heroStat, sep, compactStats);
        return card;
    }

    private VBox makeInlineStat(String label, Label valueLbl, String valueStyleClass) {
        Label caption = new Label(label);
        caption.getStyleClass().add("stat-caption");
        valueLbl.getStyleClass().addAll("kpi-inline-base", valueStyleClass);
        return new VBox(2, caption, valueLbl);
    }

    private VBox buildObservationsPanel() {
        VBox panel = new VBox(12);
        panel.getStyleClass().add("surface-card");
        panel.setPadding(new Insets(16, 18, 16, 18));
        VBox.setVgrow(panel, Priority.ALWAYS);

        Label title = new Label("Recent Wi-Fi Observations");
        title.getStyleClass().add("section-heading");

        Label hint = new Label("Select an access point row to trust its BSSID");
        hint.getStyleClass().add("muted-copy");

        VBox titleBlock = new VBox(2, title, hint);

        Button btnLockExclusive = new Button("Lock SSID to BSSID");
        btnLockExclusive.getStyleClass().add("btn-brand");
        btnLockExclusive.setOnAction(e -> lockSelectedObservationAsTrusted(true));

        Button btnAddTrusted = new Button("Add trusted BSSID");
        btnAddTrusted.getStyleClass().add("btn-neutral");
        btnAddTrusted.setOnAction(e -> lockSelectedObservationAsTrusted(false));

        FlowPane headerBar = new FlowPane(12, 8, titleBlock, btnLockExclusive, btnAddTrusted);
        headerBar.setAlignment(Pos.CENTER_LEFT);

        tblObservations = new TableView<>(observationRows);
        tblObservations.getSelectionModel().setSelectionMode(SelectionMode.SINGLE);
        tblObservations.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);
        tblObservations.setPrefHeight(420);
        VBox.setVgrow(tblObservations, Priority.ALWAYS);

        btnLockExclusive.disableProperty().bind(
                Bindings.isNull(tblObservations.getSelectionModel().selectedItemProperty()));
        btnAddTrusted.disableProperty().bind(
                Bindings.isNull(tblObservations.getSelectionModel().selectedItemProperty()));

        colTime = new TableColumn<>("Time");
        colTime.setCellValueFactory(d -> d.getValue().observedAtProperty());
        colTime.setPrefWidth(88);
        colTime.setMaxWidth(105);
        colTime.setCellFactory(col -> makeMonoCell("cell-mono-secondary"));

        TableColumn<ObservationRow, String> colSsid = new TableColumn<>("SSID");
        colSsid.setCellValueFactory(d -> d.getValue().ssidProperty());
        colSsid.setPrefWidth(155);

        TableColumn<ObservationRow, String> colBssid = new TableColumn<>("BSSID");
        colBssid.setCellValueFactory(d -> d.getValue().bssidProperty());
        colBssid.setPrefWidth(148);
        colBssid.setCellFactory(col -> makeMonoCell("cell-mono-primary"));

        TableColumn<ObservationRow, Number> colRssi = new TableColumn<>("Signal");
        colRssi.setCellValueFactory(d -> d.getValue().rssiProperty());
        colRssi.setPrefWidth(122);
        colRssi.setCellFactory(col -> new TableCell<>() {
            private final Region b1 = makeSignalBar(4);
            private final Region b2 = makeSignalBar(7);
            private final Region b3 = makeSignalBar(10);
            private final Region b4 = makeSignalBar(13);
            private final HBox bars = new HBox(2, b1, b2, b3, b4);
            private final Label lbl = new Label();
            private final HBox cellBox = new HBox(8, bars, lbl);

            {
                bars.setAlignment(Pos.BOTTOM_LEFT);
                bars.setMinWidth(20);
                cellBox.setAlignment(Pos.CENTER_LEFT);
                lbl.getStyleClass().add("cell-mono-primary");
            }

            @Override
            protected void updateItem(Number item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setGraphic(null);
                    return;
                }
                int rssi = item.intValue();
                int activeBars = rssi >= -55 ? 4 : (rssi >= -67 ? 3 : (rssi >= -78 ? 2 : 1));
                String activeClass = rssi >= -65
                        ? "sig-bar-ok"
                        : (rssi >= -78 ? "sig-bar-warn" : "sig-bar-danger");

                Region[] all = {b1, b2, b3, b4};
                for (int i = 0; i < 4; i++) {
                    all[i].getStyleClass().setAll("sig-bar",
                            i < activeBars ? activeClass : "sig-bar-inactive");
                }
                lbl.setText(rssi + " dBm");
                setGraphic(cellBox);
            }
        });

        colChannel = new TableColumn<>("Ch");
        colChannel.setCellValueFactory(d -> d.getValue().channelProperty());
        colChannel.setPrefWidth(46);
        colChannel.setMaxWidth(56);
        colChannel.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(Number item, boolean empty) {
                super.updateItem(item, empty);
                getStyleClass().removeAll("cell-mono-secondary");
                if (empty || item == null) {
                    setText(null);
                } else {
                    setText(String.valueOf(item.intValue()));
                    getStyleClass().add("cell-mono-secondary");
                }
            }
        });

        colSource = new TableColumn<>("Source");
        colSource.setCellValueFactory(d -> d.getValue().sourceProperty());
        colSource.setPrefWidth(88);
        colSource.setMaxWidth(106);
        colSource.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(String src, boolean empty) {
                super.updateItem(src, empty);
                if (empty || src == null) {
                    setGraphic(null);
                    return;
                }
                String upper = src.trim().toUpperCase(Locale.ROOT);
                Label tag = new Label(upper);
                tag.getStyleClass().add("status-tag");
                if ("REAL".equals(upper) || "HOST_GUARD".equals(upper)) {
                    tag.getStyleClass().add("tag-neutral");
                } else {
                    tag.getStyleClass().add("tag-warn");
                }
                setGraphic(tag);
            }
        });

        TableColumn<ObservationRow, String> colStatus = new TableColumn<>("Classification");
        colStatus.setCellValueFactory(d -> d.getValue().detectionProperty());
        colStatus.setPrefWidth(135);
        colStatus.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(String res, boolean empty) {
                super.updateItem(res, empty);
                if (empty || res == null) {
                    setGraphic(null);
                    return;
                }
                String upper = res.toUpperCase(Locale.ROOT);
                Label tag = new Label();
                tag.getStyleClass().add("status-tag");
                if (upper.contains("WARNING")) {
                    tag.setText("EVIL TWIN");
                    tag.getStyleClass().add("tag-danger");
                } else if (upper.contains("TRUSTED")) {
                    tag.setText("TRUSTED");
                    tag.getStyleClass().add("tag-ok");
                } else if (upper.contains("SIMULATION")) {
                    tag.setText("TEST");
                    tag.getStyleClass().add("tag-warn");
                } else {
                    tag.setText("NORMAL");
                    tag.getStyleClass().add("tag-neutral");
                }
                setGraphic(tag);
            }
        });

        tblObservations.getColumns().setAll(List.of(
                colTime, colSsid, colBssid, colRssi, colChannel, colSource, colStatus
        ));

        panel.getChildren().addAll(headerBar, tblObservations);
        return panel;
    }

    private VBox buildEventsPanel() {
        VBox panel = new VBox(12);
        panel.getStyleClass().add("surface-card");
        panel.setPadding(new Insets(16, 18, 16, 18));
        VBox.setVgrow(panel, Priority.ALWAYS);

        Label title = new Label("Incident & Prevention Log");
        title.getStyleClass().add("section-heading");

        Label sub = new Label("Recorded BSSID mismatches and host disconnects");
        sub.getStyleClass().add("muted-copy");

        VBox hdr = new VBox(2, title, sub);

        lstEvents = new ListView<>(eventItems);
        lstEvents.setPrefHeight(420);
        VBox.setVgrow(lstEvents, Priority.ALWAYS);
        lstEvents.setPlaceholder(makeEmptyStateLabel("No security events recorded yet."));

        lstEvents.setCellFactory(lv -> new ListCell<>() {
            @Override
            protected void updateItem(SecurityEventItem item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setGraphic(null);
                    setText(null);
                    return;
                }
                String upperType = item.eventType().toUpperCase(Locale.ROOT);
                boolean isPrevented = upperType.contains("PREVENTED") || upperType.contains("LOCKDOWN");

                Region edge = new Region();
                edge.setMinWidth(3);
                edge.setMaxWidth(3);
                edge.setStyle("-fx-background-color: " + (isPrevented ? ACCENT_BRAND : ACCENT_DANGER)
                        + "; -fx-background-radius: 4 0 0 4;");

                Label lblType = new Label(formatPlainEventType(item.eventType()));
                lblType.getStyleClass().add(isPrevented ? "event-type-prevented" : "event-type-alert");

                Label lblTarget = new Label(item.ssid() + "  ·  " + item.bssid());
                lblTarget.getStyleClass().add("mono-detail");
                lblTarget.setWrapText(true);

                Label lblMsg = new Label(item.message());
                lblMsg.getStyleClass().add("muted-copy");
                lblMsg.setWrapText(true);

                Label lblTime = new Label(item.severity() + "  ·  " + item.createdAt());
                lblTime.getStyleClass().add("mono-muted");

                VBox textCol = new VBox(3, lblType, lblTarget, lblMsg, lblTime);
                textCol.setPadding(new Insets(8, 10, 8, 10));
                HBox.setHgrow(textCol, Priority.ALWAYS);
                textCol.prefWidthProperty().bind(lv.widthProperty().subtract(42));

                HBox card = new HBox(0, edge, textCol);
                card.getStyleClass().add("event-item-card");
                setGraphic(card);
            }
        });

        panel.getChildren().addAll(hdr, lstEvents);
        return panel;
    }

    // ==========================================
    // VIEW 2: PROTECTED DEVICES FLEET
    // ==========================================

    private Node buildDevicesView() {
        VBox page = new VBox(16);
        page.setPadding(new Insets(20));

        // Top Card: Zero-dependency client onboarding command
        VBox enrollCard = new VBox(10);
        enrollCard.getStyleClass().add("surface-card");
        enrollCard.setPadding(new Insets(16, 18, 16, 18));

        Label eyebrow = new Label("EASY CONNECT LINK (WINDOWS LAPTOPS & MOBILE PHONES)");
        eyebrow.getStyleClass().add("eyebrow-label");

        Label copy = new Label(
                "Open the link below in any browser on another Windows laptop or mobile phone on the same Wi-Fi. Windows laptops get a 1-click launcher (no Java needed), and mobile phones connect with 1 tap.");
        copy.getStyleClass().add("muted-copy");
        copy.setWrapText(true);

        txtClientCommand = new TextField("http://" + detectPrimaryLanIp() + ":8080/connect");
        txtClientCommand.setEditable(false);
        txtClientCommand.setPrefWidth(480);
        txtClientCommand.getStyleClass().add("mono-detail");

        Button btnCopy = new Button("Copy Connect Link");
        btnCopy.getStyleClass().add("btn-brand");
        btnCopy.setOnAction(e -> {
            ClipboardContent cc = new ClipboardContent();
            cc.putString(txtClientCommand.getText());
            Clipboard.getSystemClipboard().setContent(cc);
            btnCopy.setText("Copied");
            Timeline reset = new Timeline(new KeyFrame(Duration.seconds(1.5), ev -> btnCopy.setText("Copy Connect Link")));
            reset.play();
        });

        FlowPane cmdRow = new FlowPane(8, 8, txtClientCommand, btnCopy);
        enrollCard.getChildren().addAll(eyebrow, copy, cmdRow);

        // Main Card: Live Fleet Table
        VBox fleetCard = new VBox(12);
        fleetCard.getStyleClass().add("surface-card");
        fleetCard.setPadding(new Insets(16, 18, 16, 18));
        VBox.setVgrow(fleetCard, Priority.ALWAYS);

        Label title = new Label("Protected Fleet Devices");
        title.getStyleClass().add("section-heading");

        lblFleetSummary = new Label("Policy v1  ·  1 device active");
        lblFleetSummary.getStyleClass().add("mono-muted");

        VBox hdr = new VBox(2, title, lblFleetSummary);

        tblFleetDevices = new TableView<>(fleetRows);
        tblFleetDevices.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);
        tblFleetDevices.setPrefHeight(420);
        VBox.setVgrow(tblFleetDevices, Priority.ALWAYS);

        TableColumn<FleetDeviceRow, String> cDev = new TableColumn<>("Device");
        cDev.setCellValueFactory(d -> d.getValue().deviceNameProperty());
        cDev.setPrefWidth(155);

        TableColumn<FleetDeviceRow, String> cIp = new TableColumn<>("IP Address");
        cIp.setCellValueFactory(d -> d.getValue().ipProperty());
        cIp.setPrefWidth(120);
        cIp.setCellFactory(col -> makeFleetMonoCell());

        TableColumn<FleetDeviceRow, String> cVerdict = new TableColumn<>("Status");
        cVerdict.setCellValueFactory(d -> d.getValue().verdictProperty());
        cVerdict.setPrefWidth(125);
        cVerdict.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setGraphic(null);
                    return;
                }
                Label tag = new Label();
                tag.getStyleClass().add("status-tag");
                switch (item.toUpperCase(Locale.ROOT)) {
                    case "VERIFIED_SAFE" -> { tag.setText("TRUSTED"); tag.getStyleClass().add("tag-ok"); }
                    case "THREAT_PREVENTED" -> { tag.setText("BLOCKED"); tag.getStyleClass().add("tag-ok"); }
                    case "ROGUE_DETECTED", "ROGUE_DETECTED_UNPROTECTED" -> {
                        tag.setText("EVIL TWIN"); tag.getStyleClass().add("tag-danger");
                    }
                    case "OFFLINE" -> { tag.setText("OFFLINE"); tag.getStyleClass().add("tag-warn"); }
                    default -> { tag.setText(item.replace("_", " ")); tag.getStyleClass().add("tag-neutral"); }
                }
                setGraphic(tag);
            }
        });

        TableColumn<FleetDeviceRow, String> cSsid = new TableColumn<>("Connected SSID");
        cSsid.setCellValueFactory(d -> d.getValue().ssidProperty());
        cSsid.setPrefWidth(140);

        TableColumn<FleetDeviceRow, String> cBssid = new TableColumn<>("Connected BSSID");
        cBssid.setCellValueFactory(d -> d.getValue().bssidProperty());
        cBssid.setPrefWidth(145);
        cBssid.setCellFactory(col -> makeFleetMonoCell());

        TableColumn<FleetDeviceRow, String> cPol = new TableColumn<>("Policy");
        cPol.setCellValueFactory(d -> d.getValue().policyProperty());
        cPol.setMaxWidth(80);
        cPol.setCellFactory(col -> makeFleetMonoCell());

        TableColumn<FleetDeviceRow, String> cAct = new TableColumn<>("Last Action");
        cAct.setCellValueFactory(d -> d.getValue().lastActionProperty());
        cAct.setPrefWidth(200);

        TableColumn<FleetDeviceRow, String> cCtrl = new TableColumn<>("Control");
        cCtrl.setCellValueFactory(d -> d.getValue().deviceIdProperty());
        cCtrl.setPrefWidth(130);
        cCtrl.setMinWidth(120);
        cCtrl.setSortable(false);
        cCtrl.setCellFactory(col -> new TableCell<>() {
            private final Button btn = new Button("Disconnect");
            {
                btn.getStyleClass().add("btn-subtle-danger");
                btn.setOnAction(e -> {
                    FleetDeviceRow row = getTableRow() == null ? null : getTableRow().getItem();
                    if (row == null) return;
                    if (row.isLocal()) {
                        bgExecutor.submit(() -> protectionService.disconnectHostWifiNow(
                                "Manual disconnect from Fleet Control"));
                    } else {
                        fleetManager.queueCommand(row.getDeviceId(), "DISCONNECT_WIFI");
                        refreshFleetTable();
                    }
                });
            }

            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                FleetDeviceRow row = getTableRow() == null ? null : getTableRow().getItem();
                if (empty || row == null) {
                    setGraphic(null);
                    return;
                }
                if (row.isLocal()) {
                    btn.setText("Disconnect Self");
                    btn.setDisable(false);
                } else if ("OFFLINE".equalsIgnoreCase(row.verdictProperty().get())) {
                    btn.setText("Offline");
                    btn.setDisable(true);
                } else if (fleetManager != null && fleetManager.hasPendingCommand(row.getDeviceId())) {
                    btn.setText("Sending...");
                    btn.setDisable(true);
                } else {
                    btn.setText("Disconnect");
                    btn.setDisable(false);
                }
                setGraphic(btn);
            }
        });

        tblFleetDevices.getColumns().setAll(List.of(cDev, cIp, cVerdict, cSsid, cBssid, cPol, cAct, cCtrl));
        fleetCard.getChildren().addAll(hdr, tblFleetDevices);

        page.getChildren().addAll(enrollCard, fleetCard);
        return page;
    }

    private static TableCell<FleetDeviceRow, String> makeFleetMonoCell() {
        return new TableCell<>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                getStyleClass().remove("cell-mono-primary");
                if (empty || item == null) {
                    setText(null);
                } else {
                    setText(item);
                    getStyleClass().add("cell-mono-primary");
                }
            }
        };
    }

    // ==========================================
    // VIEW 3: TRUSTED NETWORKS & DEMO WORKFLOW
    // ==========================================

    private Node buildTrustedNetworksView() {
        VBox page = new VBox(16);
        page.setPadding(new Insets(20));

        trustedLeftPanel = new VBox(14);
        trustedLeftPanel.getStyleClass().add("surface-card");
        trustedLeftPanel.setPadding(new Insets(18));

        Label title = new Label("Trusted Access Point Fingerprints");
        title.getStyleClass().add("section-heading");

        Label desc = new Label(
                "When an SSID is listed here, any access point broadcasting that same SSID from an unlisted BSSID is classified as a potential Evil Twin. With Auto-disconnect enabled, Windows immediately drops untrusted BSSIDs.");
        desc.getStyleClass().add("muted-copy");
        desc.setWrapText(true);

        tblTrustedProfiles = new TableView<>(trustedProfileRows);
        tblTrustedProfiles.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);
        tblTrustedProfiles.setPrefHeight(280);
        VBox.setVgrow(tblTrustedProfiles, Priority.ALWAYS);

        TableColumn<DetectionEngine.TrustedProfile, String> cSsid = new TableColumn<>("Protected SSID");
        cSsid.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getSsid()));

        TableColumn<DetectionEngine.TrustedProfile, String> cBssid = new TableColumn<>("Authorized BSSID");
        cBssid.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getBssid()));
        cBssid.setCellFactory(col -> makeMonoProfileCell());

        TableColumn<DetectionEngine.TrustedProfile, String> cEnc = new TableColumn<>("Security");
        cEnc.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getExpectedEncryption()));
        cEnc.setMaxWidth(95);

        TableColumn<DetectionEngine.TrustedProfile, String> cScope = new TableColumn<>("Twin / Mesh Scope");
        cScope.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().describePolicyMode()));

        tblTrustedProfiles.getColumns().setAll(List.of(cSsid, cBssid, cEnc, cScope));

        TextField txtSsid = new TextField();
        txtSsid.setPromptText("SSID (e.g. Tharun's F16)");
        txtSsid.setPrefWidth(175);

        TextField txtBssid = new TextField();
        txtBssid.setPromptText("BSSID (AA:BB:CC:DD:EE:FF)");
        txtBssid.setPrefWidth(175);

        ComboBox<String> cmbEnc = new ComboBox<>(
                FXCollections.observableArrayList("SECURED", "OPEN", "ANY"));
        cmbEnc.setValue("SECURED");

        ComboBox<String> cmbScope = new ComboBox<>(
                FXCollections.observableArrayList("Strict single device", "Campus mesh OUI"));
        cmbScope.setValue("Strict single device");

        FlowPane inputRow = new FlowPane(10, 8, txtSsid, txtBssid, cmbEnc, cmbScope);

        Button btnLockExclusive = new Button("Save trusted rule");
        btnLockExclusive.getStyleClass().add("btn-brand");
        btnLockExclusive.setOnAction(e -> {
            try {
                boolean allowMesh = "Campus mesh OUI".equals(cmbScope.getValue());
                detectionEngine.replaceTrustedBssidForSsid(
                        txtSsid.getText(), txtBssid.getText(), cmbEnc.getValue(), allowMesh);
                refreshTrustedProfilesTable();
                protectionService.pollAndEnforceHostWifi();
            } catch (Exception ex) {
                showMessage(ex.getMessage());
            }
        });

        Button btnAddMulti = new Button("Add BSSID to SSID");
        btnAddMulti.getStyleClass().add("btn-neutral");
        btnAddMulti.setOnAction(e -> {
            try {
                detectionEngine.addOrUpdateTrustedProfile(
                        txtSsid.getText(), txtBssid.getText(), cmbEnc.getValue());
                refreshTrustedProfilesTable();
                protectionService.pollAndEnforceHostWifi();
            } catch (Exception ex) {
                showMessage(ex.getMessage());
            }
        });

        Button btnRemove = new Button("Remove selected");
        btnRemove.getStyleClass().add("btn-subtle-danger");
        btnRemove.disableProperty().bind(
                Bindings.isNull(tblTrustedProfiles.getSelectionModel().selectedItemProperty()));
        btnRemove.setOnAction(e -> {
            DetectionEngine.TrustedProfile sel = tblTrustedProfiles.getSelectionModel().getSelectedItem();
            if (sel != null) {
                detectionEngine.removeTrustedProfile(sel.getSsid(), sel.getBssid());
                refreshTrustedProfilesTable();
                protectionService.pollAndEnforceHostWifi();
            }
        });

        FlowPane actionRow = new FlowPane(8, 8, btnLockExclusive, btnAddMulti, btnRemove);
        trustedLeftPanel.getChildren().addAll(title, desc, tblTrustedProfiles, inputRow, actionRow);

        trustedRightPanel = new VBox(14);
        trustedRightPanel.getStyleClass().add("surface-card");
        trustedRightPanel.setPadding(new Insets(18));

        Label procTitle = new Label("Live Verification Procedure");
        procTitle.getStyleClass().add("section-heading");

        VBox stepsList = new VBox(12,
                buildStepItem("01", "Register legitimate hotspot",
                        "Turn on Phone 1's Wi-Fi hotspot, connect this laptop to it, and click 'Trust current Wi-Fi' on the Monitor view."),
                buildStepItem("02", "Start duplicate SSID hotspot",
                        "Set Phone 2's hotspot to the exact same SSID name and enable it. ESP32-S3 detects the second hardware BSSID over the air as REAL and logs a warning."),
                buildStepItem("03", "Observe host disconnection",
                        "Turn off Phone 1 or connect Windows to Phone 2's hotspot. Within 1.5 seconds of associating with the unlisted BSSID, RogueEye disconnects the Wi-Fi adapter, sets the Windows profile to manual mode, and records the event in MySQL.")
        );

        Separator sep = new Separator(Orientation.HORIZONTAL);

        Label profileTitle = new Label("Windows Wi-Fi Profile Mode");
        profileTitle.getStyleClass().add("eyebrow-label");

        TextField txtProfileName = new TextField("Tharun's F16");
        txtProfileName.setPrefWidth(190);

        Button btnManualLock = new Button("Set manual connect");
        btnManualLock.getStyleClass().add("btn-neutral");
        btnManualLock.setOnAction(e -> bgExecutor.submit(() ->
                protectionService.setWindowsProfileConnectionMode(txtProfileName.getText(), false)));

        Button btnRestoreAuto = new Button("Restore auto-connect");
        btnRestoreAuto.getStyleClass().add("btn-neutral");
        btnRestoreAuto.setOnAction(e -> bgExecutor.submit(() ->
                protectionService.setWindowsProfileConnectionMode(txtProfileName.getText(), true)));

        FlowPane profileControls = new FlowPane(8, 8, txtProfileName, btnManualLock, btnRestoreAuto);
        trustedRightPanel.getChildren().addAll(procTitle, stepsList, sep, profileTitle, profileControls);

        VBox.setVgrow(trustedSplitContainer, Priority.ALWAYS);
        page.getChildren().add(trustedSplitContainer);
        return page;
    }

    private HBox buildStepItem(String num, String heading, String copy) {
        Label numLbl = new Label(num);
        numLbl.getStyleClass().add("step-number");
        numLbl.setMinWidth(26);

        Label h = new Label(heading);
        h.getStyleClass().add("item-heading");

        Label p = new Label(copy);
        p.getStyleClass().add("muted-copy");
        p.setWrapText(true);

        VBox text = new VBox(3, h, p);
        HBox.setHgrow(text, Priority.ALWAYS);
        return new HBox(10, numLbl, text);
    }

    // ==========================================
    // VIEW 3: ANALYTICS CHARTS
    // ==========================================

    private Node buildAnalyticsView() {
        VBox page = new VBox(16);
        page.setPadding(new Insets(20));

        pieClassifications = new PieChart();
        pieClassifications.setTitle("Observation Classifications");
        pieClassifications.setLabelsVisible(true);
        pieClassifications.setAnimated(false);
        pieClassifications.setPrefHeight(290);
        pieCard = wrapChartCard(pieClassifications);

        CategoryAxis chX = new CategoryAxis();
        chX.setLabel("Channel");
        chX.setAnimated(false);
        NumberAxis chY = new NumberAxis();
        chY.setLabel("Access points");
        chY.setAnimated(false);
        barChannels = new BarChart<>(chX, chY);
        barChannels.setTitle("Access Points per Channel");
        barChannels.setLegendVisible(false);
        barChannels.setAnimated(false);
        barChannels.setPrefHeight(290);
        barCard = wrapChartCard(barChannels);

        CategoryAxis rssiX = new CategoryAxis();
        rssiX.setLabel("Observation ID");
        rssiX.setAnimated(false);
        NumberAxis rssiY = new NumberAxis(-100, -20, 10);
        rssiY.setLabel("dBm");
        rssiY.setAnimated(false);
        lineRssi = new LineChart<>(rssiX, rssiY);
        lineRssi.setTitle("Recent RSSI Readings (dBm)");
        lineRssi.setAnimated(false);
        lineRssi.setLegendVisible(false);
        lineRssi.setPrefHeight(300);
        VBox lineCard = wrapChartCard(lineRssi);
        VBox.setVgrow(lineCard, Priority.ALWAYS);

        page.getChildren().addAll(chartsTopContainer, lineCard);
        return page;
    }

    private VBox wrapChartCard(Node chart) {
        VBox box = new VBox(chart);
        box.getStyleClass().add("surface-card");
        box.setPadding(new Insets(14));
        VBox.setVgrow(chart, Priority.ALWAYS);
        return box;
    }

    // ==========================================
    // VIEW 4: ESP32-S3 SERIAL STREAM
    // ==========================================

    private Node buildSerialView() {
        VBox page = new VBox(16);
        page.setPadding(new Insets(20));

        VBox metaCard = new VBox(10);
        metaCard.getStyleClass().add("surface-card");
        metaCard.setPadding(new Insets(16, 18, 16, 18));

        Label epLabel = new Label("HTTP INGESTION ENDPOINT");
        epLabel.getStyleClass().add("eyebrow-label");

        lblHardwareServerUrl = new Label("http://localhost:8080/scan");
        lblHardwareServerUrl.getStyleClass().add("mono-detail");

        lblHardwareStats = new Label("Serial port idle");
        lblHardwareStats.getStyleClass().add("muted-copy");
        lblHardwareStats.setWrapText(true);

        Button btnRegisterEspAp = new Button("Register ESP32 SoftAP as Trusted");
        btnRegisterEspAp.getStyleClass().add("btn-brand");
        btnRegisterEspAp.setOnAction(e -> {
            String ssid = serialService.getLocalSoftApSsid();
            String bssid = serialService.getLocalSoftApBssid();
            String enc = serialService.getLocalSoftApEncryption();
            if (ssid == null || ssid.isBlank() || bssid == null || bssid.isBlank()) {
                showMessage("No ESP32 SoftAP identity received yet. Connect ESP32-S3 running rogueeye_esp32s3_trusted_ap firmware first.");
                return;
            }
            detectionEngine.replaceTrustedBssidForSsid(ssid, bssid, enc, false);
            refreshTrustedProfilesTable();
            protectionService.pollAndEnforceHostWifi();
            showMessage("Registered ESP32-S3 SoftAP as Trusted (Strict Single Device):\nSSID: "
                    + ssid + "\nBSSID: " + bssid + "\nSecurity: " + enc);
        });

        Button btnReleasePort = new Button("Release COM port");
        btnReleasePort.getStyleClass().add("btn-neutral");
        btnReleasePort.setOnAction(e -> bgExecutor.submit(() -> serialService.disconnect()));

        Button btnClearLog = new Button("Clear output");
        btnClearLog.getStyleClass().add("btn-neutral");
        btnClearLog.setOnAction(e -> txtSerialConsole.clear());

        FlowPane actions = new FlowPane(8, 8, btnRegisterEspAp, btnReleasePort, btnClearLog);
        metaCard.getChildren().addAll(epLabel, lblHardwareServerUrl, lblHardwareStats, actions);

        VBox logCard = new VBox(10);
        logCard.getStyleClass().add("surface-card");
        logCard.setPadding(new Insets(16, 18, 16, 18));
        VBox.setVgrow(logCard, Priority.ALWAYS);

        Label consoleHeading = new Label("Serial Output (115200 baud)");
        consoleHeading.getStyleClass().add("section-heading");

        txtSerialConsole = new TextArea();
        txtSerialConsole.setEditable(false);
        txtSerialConsole.setPrefHeight(460);
        txtSerialConsole.getStyleClass().add("serial-textarea");
        VBox.setVgrow(txtSerialConsole, Priority.ALWAYS);

        logCard.getChildren().addAll(consoleHeading, txtSerialConsole);
        page.getChildren().addAll(metaCard, logCard);
        return page;
    }

    // ==========================================
    // RESPONSIVE BREAKPOINT ENGINE (DESKTOP -> 375px)
    // ==========================================

    private void applyResponsiveLayout(double width) {
        int tier = width < MOBILE_BREAKPOINT ? 0 : (width < COMPACT_BREAKPOINT ? 1 : 2);
        if (tier == currentLayoutTier) {
            return;
        }
        currentLayoutTier = tier;

        if (colTime != null && colChannel != null && colSource != null) {
            boolean showSecondary = tier >= 1;
            colTime.setVisible(showSecondary);
            colChannel.setVisible(showSecondary);
            colSource.setVisible(tier == 2);
        }

        if (tier == 2) {
            topFocalContainer.getChildren().setAll(makeWeightedGrid(hostHeroCard, summaryTelemetryCard, 60, 40));
            mainWorkspaceContainer.getChildren().setAll(makeWeightedGrid(observationsPanel, eventsPanel, 66, 34));
            trustedSplitContainer.getChildren().setAll(makeWeightedGrid(trustedLeftPanel, trustedRightPanel, 56, 44));
            chartsTopContainer.getChildren().setAll(makeWeightedGrid(pieCard, barCard, 48, 52));
        } else {
            topFocalContainer.getChildren().setAll(makeStackedColumn(hostHeroCard, summaryTelemetryCard));
            mainWorkspaceContainer.getChildren().setAll(makeStackedColumn(observationsPanel, eventsPanel));
            trustedSplitContainer.getChildren().setAll(makeStackedColumn(trustedLeftPanel, trustedRightPanel));
            chartsTopContainer.getChildren().setAll(makeStackedColumn(pieCard, barCard));
        }
    }

    private GridPane makeWeightedGrid(Node left, Node right, double leftPct, double rightPct) {
        GridPane g = new GridPane();
        g.setHgap(16);
        ColumnConstraints c1 = new ColumnConstraints();
        c1.setPercentWidth(leftPct);
        c1.setHgrow(Priority.ALWAYS);
        ColumnConstraints c2 = new ColumnConstraints();
        c2.setPercentWidth(rightPct);
        c2.setHgrow(Priority.ALWAYS);
        g.getColumnConstraints().addAll(c1, c2);
        GridPane.setVgrow(left, Priority.ALWAYS);
        GridPane.setVgrow(right, Priority.ALWAYS);
        g.add(left, 0, 0);
        g.add(right, 1, 0);
        return g;
    }

    private VBox makeStackedColumn(Node first, Node second) {
        VBox col = new VBox(14, first, second);
        col.setFillWidth(true);
        return col;
    }

    // ==========================================
    // LIVE DATA SYNC
    // ==========================================

    private void refreshAllDataAsync() {
        if (!refreshInFlight.compareAndSet(false, true)) {
            return;
        }
        bgExecutor.submit(() -> {
            try {
                Map<String, Object> stats = databaseStorage.getDashboardStats();
                List<Map<String, Object>> recentObs = databaseStorage.getRecentObservations(45);
                List<Map<String, Object>> events = databaseStorage.getDetectionEvents(30);
                Map<Integer, Long> channels = databaseStorage.getChannelDistribution();

                Platform.runLater(() -> {
                    dotMysql.setFill(Color.web(ACCENT_OK));
                    lblMysqlStatus.setText("MySQL online");

                    long total = toLong(stats.get("totalObservations"));
                    long aps = toLong(stats.get("totalAccessPoints"));
                    long trusted = toLong(stats.get("trustedObservations"));
                    long suspicious = toLong(stats.get("suspiciousObservations"));
                    long prevented = toLong(stats.get("preventedEvents"));
                    long real = toLong(stats.get("realObservations"));
                    long test = toLong(stats.get("testObservations"));
                    long normal = toLong(stats.get("normalObservations"));

                    valTotalObs.setText(String.format("%,d", total));
                    valObsBreakdown.setText(real + " real radio  ·  " + test + " test");
                    valUniqueAps.setText(String.valueOf(aps));
                    valTrustedObs.setText(String.valueOf(trusted));
                    valSuspiciousObs.setText(String.valueOf(suspicious));
                    valPreventedEvents.setText(String.valueOf(prevented));
                    valLastUpdated.setText("Updated " + LocalTime.now().format(TIME_FMT));

                    ObservationRow prevSel = tblObservations.getSelectionModel().getSelectedItem();
                    List<ObservationRow> mappedRows = recentObs.stream().map(m -> new ObservationRow(
                            formatShortTime(String.valueOf(m.getOrDefault("observedAt", ""))),
                            String.valueOf(m.getOrDefault("ssid", "—")),
                            String.valueOf(m.getOrDefault("bssid", "—")),
                            (int) toLong(m.get("rssi")),
                            (int) toLong(m.get("channel")),
                            String.valueOf(m.getOrDefault("source", "REAL")),
                            String.valueOf(m.getOrDefault("detectionResult", "NORMAL"))
                    )).toList();
                    observationRows.setAll(mappedRows);

                    if (prevSel != null) {
                        for (ObservationRow r : observationRows) {
                            if (r.bssidProperty().get().equals(prevSel.bssidProperty().get())
                                    && r.ssidProperty().get().equals(prevSel.ssidProperty().get())) {
                                tblObservations.getSelectionModel().select(r);
                                break;
                            }
                        }
                    }

                    List<SecurityEventItem> mappedEvents = events.stream().map(m -> new SecurityEventItem(
                            String.valueOf(m.getOrDefault("eventType", "ALERT")),
                            String.valueOf(m.getOrDefault("severity", "HIGH")),
                            String.valueOf(m.getOrDefault("message", "")),
                            String.valueOf(m.getOrDefault("ssid", "")),
                            String.valueOf(m.getOrDefault("bssid", "")),
                            formatShortTime(String.valueOf(m.getOrDefault("createdAt", "")))
                    )).toList();
                    eventItems.setAll(mappedEvents);

                    cachedTrusted = trusted;
                    cachedNormal = normal;
                    cachedSuspicious = suspicious;
                    cachedTest = test;
                    cachedChannels = channels;
                    cachedRecentObs = recentObs;

                    if (activeViewIndex == 3) {
                        updateCharts(trusted, normal, suspicious, test, channels, recentObs);
                    }
                    refreshFleetTable();
                    updateEsp32UiStatus();
                    updateDemoCollisionCard(recentObs);
                });
            } catch (Exception ex) {
                Platform.runLater(() -> {
                    dotMysql.setFill(Color.web(ACCENT_DANGER));
                    lblMysqlStatus.setText("MySQL error");
                });
            } finally {
                refreshInFlight.set(false);
            }
        });
    }

    private void updateCharts(
            long trusted,
            long normal,
            long suspicious,
            long test,
            Map<Integer, Long> channels,
            List<Map<String, Object>> recentObs) {

        pieClassifications.setData(FXCollections.observableArrayList(
                new PieChart.Data("Trusted (" + trusted + ")", Math.max(0, trusted)),
                new PieChart.Data("Normal (" + normal + ")", Math.max(0, normal)),
                new PieChart.Data("Evil Twin (" + suspicious + ")", Math.max(0, suspicious)),
                new PieChart.Data("Test (" + test + ")", Math.max(0, test))
        ));

        XYChart.Series<String, Number> chSeries = new XYChart.Series<>();
        for (Map.Entry<Integer, Long> entry : channels.entrySet()) {
            chSeries.getData().add(new XYChart.Data<>(String.valueOf(entry.getKey()), entry.getValue()));
        }
        barChannels.getData().setAll(List.of(chSeries));

        XYChart.Series<String, Number> rssiSeries = new XYChart.Series<>();
        int take = Math.min(18, recentObs.size());
        for (int i = take - 1; i >= 0; i--) {
            Map<String, Object> row = recentObs.get(i);
            String label = "#" + row.get("observationId");
            int rssi = (int) toLong(row.get("rssi"));
            rssiSeries.getData().add(new XYChart.Data<>(label, rssi));
        }
        lineRssi.getData().setAll(List.of(rssiSeries));
    }

    private void updateHostHeroCard(WifiProtectionService.HostWifiStatus status) {
        lblHostVerdictTag.getStyleClass().removeAll("tag-ok", "tag-neutral", "tag-warn", "tag-danger");

        switch (status.safetyVerdict()) {
            case VERIFIED_SAFE -> {
                hostAccentStrip.setStyle("-fx-background-color: " + ACCENT_OK + "; -fx-background-radius: 8 0 0 8;");
                lblHostVerdictTag.setText("Trusted BSSID");
                lblHostVerdictTag.getStyleClass().add("tag-ok");
                lblHostSsidHeadline.setText(status.ssid());
                lblHostBssidMeta.setText(String.format(
                        "BSSID %s  ·  %s Ch %d  ·  %d dBm (%d%%)",
                        status.bssid(), status.band(), status.channel(), status.rssiDbm(), status.signalPercent()
                ));
                lblHostDetailCopy.setText("Connected hardware BSSID matches your trusted network list.");
            }
            case UNPROTECTED_NORMAL -> {
                hostAccentStrip.setStyle("-fx-background-color: " + ACCENT_MUTED + "; -fx-background-radius: 8 0 0 8;");
                lblHostVerdictTag.setText("Unlisted network");
                lblHostVerdictTag.getStyleClass().add("tag-neutral");
                lblHostSsidHeadline.setText(status.ssid());
                lblHostBssidMeta.setText(String.format(
                        "BSSID %s  ·  %s Ch %d  ·  %d dBm (%d%%)",
                        status.bssid(), status.band(), status.channel(), status.rssiDbm(), status.signalPercent()
                ));
                lblHostDetailCopy.setText("SSID is not in your trusted list. Click 'Trust current Wi-Fi' to lock its BSSID.");
            }
            case ROGUE_DETECTED_UNPROTECTED -> {
                hostAccentStrip.setStyle("-fx-background-color: " + ACCENT_DANGER + "; -fx-background-radius: 8 0 0 8;");
                lblHostVerdictTag.setText("BSSID mismatch");
                lblHostVerdictTag.getStyleClass().add("tag-danger");
                lblHostSsidHeadline.setText(status.ssid() + " (Untrusted AP)");
                lblHostBssidMeta.setText(String.format(
                        "Connected BSSID %s  ·  Ch %d  ·  Auto-disconnect is off",
                        status.bssid(), status.channel()
                ));
                lblHostDetailCopy.setText(status.detailMessage());
            }
            case THREAT_PREVENTED -> {
                hostAccentStrip.setStyle("-fx-background-color: " + ACCENT_BRAND + "; -fx-background-radius: 8 0 0 8;");
                lblHostVerdictTag.setText("Connection blocked");
                lblHostVerdictTag.getStyleClass().add("tag-ok");
                lblHostSsidHeadline.setText("Disconnected from " + status.ssid());
                lblHostBssidMeta.setText("Blocked untrusted BSSID " + status.bssid());
                lblHostDetailCopy.setText("Windows Wi-Fi connection was dropped and profile switched to manual connect.");
            }
            case DISCONNECTED -> {
                hostAccentStrip.setStyle("-fx-background-color: " + ACCENT_MUTED + "; -fx-background-radius: 8 0 0 8;");
                lblHostVerdictTag.setText("Disconnected");
                lblHostVerdictTag.getStyleClass().add("tag-neutral");
                lblHostSsidHeadline.setText("No active Wi-Fi connection");
                lblHostBssidMeta.setText(status.adapterDescription());
                lblHostDetailCopy.setText(status.detailMessage());
            }
        }
    }

    private void updateEsp32UiStatus() {
        boolean usbUp = serialService.isConnected();
        boolean httpSeen = coordinator.getLastHttpScanTime() != null;

        if (usbUp) {
            int scanNum = serialService.getLastScanNumber();
            dotEsp.setFill(Color.web(ACCENT_OK));
            lblEspStatus.setText(serialService.getConnectedPortName()
                    + (scanNum > 0 ? " · #" + scanNum : ""));
        } else if (httpSeen) {
            dotEsp.setFill(Color.web(ACCENT_OK));
            lblEspStatus.setText("ESP32 HTTP");
        } else {
            dotEsp.setFill(Color.web(ACCENT_MUTED));
            lblEspStatus.setText("USB idle");
        }

        lblHardwareStats.setText("Serial: " + serialService.getStatusMessage()
                + "   ·   Last HTTP POST: " + (httpSeen ? coordinator.getLastHttpScanTime().format(TIME_FMT) : "none"));
    }

    private void syncGuardToggleState() {
        boolean on = protectionService.isActiveGuardEnabled();
        btnToggleGuard.getStyleClass().removeAll("btn-neutral", "btn-neutral-active");
        btnToggleGuard.setText(on ? "Auto-disconnect: On" : "Auto-disconnect: Off");
        btnToggleGuard.getStyleClass().add(on ? "btn-neutral-active" : "btn-neutral");
    }

    private void trustCurrentHostWifi() {
        WifiProtectionService.HostWifiStatus st = protectionService.getLatestStatus();
        if (!st.connected() || st.ssid().isBlank() || st.bssid().isBlank()) {
            showMessage("Connect this laptop to a Wi-Fi network first.");
            return;
        }
        String enc = st.authentication().toUpperCase(Locale.ROOT).contains("OPEN") ? "OPEN" : "SECURED";
        detectionEngine.trustNetworkSmart(
                st.ssid(), st.bssid(), enc, apHistory.getLatestAccessPoints());
        refreshTrustedProfilesTable();
        protectionService.pollAndEnforceHostWifi();
    }

    private void lockSelectedObservationAsTrusted(boolean exclusive) {
        ObservationRow sel = tblObservations.getSelectionModel().getSelectedItem();
        if (sel == null) {
            return;
        }
        if (exclusive) {
            boolean isMeshCandidate = !DetectionEngine.isLocallyAdministeredMac(sel.bssidProperty().get());
            detectionEngine.replaceTrustedBssidForSsid(
                    sel.ssidProperty().get(), sel.bssidProperty().get(), "ANY", isMeshCandidate);
        } else {
            detectionEngine.addOrUpdateTrustedProfile(
                    sel.ssidProperty().get(), sel.bssidProperty().get(), "ANY");
        }
        refreshTrustedProfilesTable();
        protectionService.pollAndEnforceHostWifi();
    }

    private void refreshTrustedProfilesTable() {
        if (fleetManager != null) {
            fleetManager.incrementPolicyVersion();
        }
        trustedProfileRows.setAll(detectionEngine.getTrustedProfiles());
        if (serialService != null && serialService.isConnected()) {
            bgExecutor.submit(() -> serialService.syncRulesToEsp32(detectionEngine.getTrustedProfiles()));
        }
    }

    private void updateDemoCollisionCard(List<Map<String, Object>> recentObs) {
        if (lblDemoCollisionSsid == null) {
            return;
        }
        WifiProtectionService.HostWifiStatus host = protectionService.getLatestStatus();
        String hostName = System.getenv().getOrDefault("COMPUTERNAME", "This Laptop");
        lblDemoEndpoint.setText(host.connected()
                ? hostName + " -> " + host.ssid() + " [" + host.bssid() + "]"
                : hostName + " (Wi-Fi Disconnected)");
        lblDemoDisconnectStatus.setText(protectionService.getLastActionSummary());

        Map<String, Object> latestWarning = null;
        if (recentObs != null) {
            for (Map<String, Object> row : recentObs) {
                String res = String.valueOf(row.getOrDefault("detectionResult", ""));
                if (res.toUpperCase(Locale.ROOT).startsWith("WARNING")) {
                    latestWarning = row;
                    break;
                }
            }
        }

        lblDemoThreatPriority.getStyleClass().removeAll("tag-ok", "tag-neutral", "tag-warn", "tag-danger");
        if (latestWarning != null) {
            String ssid = String.valueOf(latestWarning.getOrDefault("ssid", "—"));
            String rogueBssid = String.valueOf(latestWarning.getOrDefault("bssid", "—"));
            String observedEnc = String.valueOf(latestWarning.getOrDefault("encryption", "UNKNOWN"));
            String ts = String.valueOf(latestWarning.getOrDefault("observedAt", "—"));
            String res = String.valueOf(latestWarning.getOrDefault("detectionResult", ""));

            List<String> trustedList = detectionEngine.getTrustedBssidsForSsid(ssid);
            String trustedStr = trustedList.isEmpty() ? "(none registered)" : String.join(", ", trustedList);

            String expectedEnc = detectionEngine.getTrustedProfiles().stream()
                    .filter(p -> p.getSsid().equals(ssid))
                    .map(DetectionEngine.TrustedProfile::getExpectedEncryption)
                    .findFirst().orElse("ANY");

            lblDemoCollisionSsid.setText(ssid + " (COLLISION DETECTED)");
            lblDemoTrustedBssid.setText(trustedStr);
            lblDemoRogueBssid.setText(rogueBssid);
            lblDemoEncryption.setText("Observed: " + observedEnc + "  |  Expected: " + expectedEnc);
            lblDemoTimestamp.setText(ts);

            boolean critical = host.safetyVerdict() == WifiProtectionService.SafetyVerdict.THREAT_PREVENTED
                    || host.safetyVerdict() == WifiProtectionService.SafetyVerdict.ROGUE_DETECTED_UNPROTECTED
                    || res.contains("Host Association Blocked");
            lblDemoThreatPriority.setText(critical ? "CRITICAL" : "HIGH");
            lblDemoThreatPriority.getStyleClass().add("tag-danger");
        } else {
            lblDemoCollisionSsid.setText("No active SSID collision");
            lblDemoTrustedBssid.setText(host.connected() && host.safetyVerdict() == WifiProtectionService.SafetyVerdict.VERIFIED_SAFE
                    ? host.bssid() : "—");
            lblDemoRogueBssid.setText("—");
            lblDemoEncryption.setText(host.connected() ? host.authentication() : "—");
            lblDemoTimestamp.setText("—");
            lblDemoThreatPriority.setText("NONE");
            lblDemoThreatPriority.getStyleClass().add("tag-ok");
        }

        RogueEyeServer.DemoPortalEvent portal = httpServer == null ? null : httpServer.getLatestPortalEvent();
        if (portal != null) {
            lblDemoPortalEvent.setText("[USER-SUBMITTED TEST EVENT — NOT ESP32-DETECTED] "
                    + portal.message() + " (Client " + portal.clientIp() + " @ " + portal.timestamp() + ")");
        } else {
            lblDemoPortalEvent.setText("None yet (User-submitted HTTP test event — NOT ESP32-detected)");
        }
    }

    private void refreshFleetTable() {
        if (fleetManager == null || lblFleetSummary == null) {
            return;
        }
        List<FleetDeviceRow> rows = new java.util.ArrayList<>();

        // Always list this controller laptop first
        WifiProtectionService.HostWifiStatus local = protectionService.getLatestStatus();
        rows.add(new FleetDeviceRow(
                "__LOCAL__",
                true,
                "This Laptop (Controller)",
                detectPrimaryLanIp(),
                local.safetyVerdict().name(),
                local.connected() ? local.ssid() : "—",
                local.connected() ? local.bssid() : "—",
                "v" + fleetManager.getPolicyVersion(),
                protectionService.getLastActionSummary()
        ));

        int onlineClients = 0;
        for (EndpointFleetManager.ClientDeviceState d : fleetManager.getAllDevices()) {
            boolean online = EndpointFleetManager.isOnline(d);
            if (online) {
                onlineClients++;
            }
            rows.add(new FleetDeviceRow(
                    d.deviceId(),
                    false,
                    d.deviceName(),
                    d.ipAddress(),
                    online ? d.verdict() : "OFFLINE",
                    d.connected() ? d.ssid() : "—",
                    d.connected() ? d.bssid() : "—",
                    "v" + d.policyVersion(),
                    d.lastAction().isBlank() ? "Active" : d.lastAction()
            ));
        }

        fleetRows.setAll(rows);
        lblFleetSummary.setText("Policy v" + fleetManager.getPolicyVersion()
                + "  ·  Controller + " + onlineClients + " remote device(s) online");
    }

    private void refreshSerialPortDropdown() {
        List<String> ports = serialService.getAvailablePorts();
        cmbSerialPorts.getItems().setAll(ports);
        if (!ports.isEmpty() && cmbSerialPorts.getValue() == null) {
            cmbSerialPorts.setValue(ports.getFirst());
        }
    }

    private void enqueueSerialLine(String line) {
        if (pendingSerialLines.size() < 400) {
            pendingSerialLines.offer("[" + LocalTime.now().format(TIME_FMT) + "] " + line);
        }
    }

    private void flushSerialLogBatch() {
        if (txtSerialConsole == null || pendingSerialLines.isEmpty()) {
            return;
        }
        StringBuilder sb = new StringBuilder();
        String line;
        int count = 0;
        while ((line = pendingSerialLines.poll()) != null && count < 120) {
            sb.append(line).append('\n');
            count++;
        }
        if (sb.isEmpty()) {
            return;
        }
        if (txtSerialConsole.getLength() > 14_000) {
            txtSerialConsole.deleteText(0, 6_000);
        }
        txtSerialConsole.appendText(sb.toString());
    }

    private void showMessage(String msg) {
        Alert dlg = new Alert(Alert.AlertType.INFORMATION);
        dlg.setTitle("RogueEye");
        dlg.setHeaderText(null);
        dlg.setContentText(msg);
        dlg.showAndWait();
    }

    private void shutdownAll() {
        try {
            if (autoRefreshTimeline != null) {
                autoRefreshTimeline.stop();
            }
            if (protectionService != null) {
                protectionService.stop();
            }
            if (serialService != null) {
                serialService.disconnect();
            }
            if (httpServer != null) {
                httpServer.stop();
            }
            bgExecutor.shutdownNow();
        } catch (Exception ignored) {
        }
        Platform.exit();
    }

    // ==========================================
    // SMALL UI PRIMITIVES & THEME TOKEN SYSTEM
    // ==========================================

    private static HBox makeStatusIndicator(Circle dot, Label label) {
        HBox box = new HBox(6, dot, label);
        box.setAlignment(Pos.CENTER_LEFT);
        box.getStyleClass().add("status-chip");
        return box;
    }

    private static Region makeSignalBar(double height) {
        Region r = new Region();
        r.setMinSize(3, height);
        r.setMaxSize(3, height);
        return r;
    }

    private static Label makeEmptyStateLabel(String text) {
        Label l = new Label(text);
        l.getStyleClass().add("muted-copy");
        return l;
    }

    private static TableCell<ObservationRow, String> makeMonoCell(String styleClass) {
        return new TableCell<>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                getStyleClass().removeAll("cell-mono-primary", "cell-mono-secondary");
                if (empty || item == null) {
                    setText(null);
                } else {
                    setText(item);
                    getStyleClass().add(styleClass);
                }
            }
        };
    }

    private static TableCell<DetectionEngine.TrustedProfile, String> makeMonoProfileCell() {
        return new TableCell<>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                getStyleClass().remove("cell-mono-primary");
                if (empty || item == null) {
                    setText(null);
                } else {
                    setText(item);
                    getStyleClass().add("cell-mono-primary");
                }
            }
        };
    }

    private static String formatPlainEventType(String raw) {
        if (raw == null) {
            return "Security event";
        }
        return switch (raw.toUpperCase(Locale.ROOT)) {
            case "THREAT_PREVENTED_DISCONNECT" -> "Blocked untrusted BSSID";
            case "PROACTIVE_ROAM_LOCKDOWN" -> "Locked Windows auto-roam";
            case "POTENTIAL_EVIL_TWIN" -> "Potential Evil Twin";
            default -> raw.replace('_', ' ');
        };
    }

    private static long toLong(Object v) {
        if (v instanceof Number n) {
            return n.longValue();
        }
        if (v != null) {
            try {
                return Long.parseLong(v.toString());
            } catch (NumberFormatException ignored) {
            }
        }
        return 0L;
    }

    private static String formatShortTime(String rawTimestamp) {
        if (rawTimestamp == null || rawTimestamp.isBlank() || "null".equals(rawTimestamp)) {
            return "—";
        }
        String trimmed = rawTimestamp.trim();
        int space = trimmed.indexOf(' ');
        if (space > 0 && space + 1 < trimmed.length()) {
            String timePart = trimmed.substring(space + 1);
            int dot = timePart.indexOf('.');
            return dot > 0 ? timePart.substring(0, dot) : timePart;
        }
        return trimmed;
    }

    private static String detectPrimaryLanIp() {
        try {
            Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
            for (NetworkInterface ni : Collections.list(interfaces)) {
                if (!ni.isUp() || ni.isLoopback() || ni.isVirtual()) {
                    continue;
                }
                String disp = ni.getDisplayName().toLowerCase(Locale.ROOT);
                if (disp.contains("tailscale") || disp.contains("virtual") || disp.contains("vmware")) {
                    continue;
                }
                for (InetAddress addr : Collections.list(ni.getInetAddresses())) {
                    if (addr instanceof Inet4Address && !addr.isLoopbackAddress()) {
                        return addr.getHostAddress();
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return "localhost";
    }

    private static String buildStylesheetDataUri(boolean dark) {
        // Complete token set for Dark Mode vs Light Mode
        String bgCanvas = dark ? "#0C0E12" : "#F3F5F8";
        String bgTopBar = dark ? "#101318" : "#FFFFFF";
        String bgCard = dark ? "#13161C" : "#FFFFFF";
        String bgSubtle = dark ? "#161920" : "#EDF1F6";
        String bgInput = dark ? "#161A22" : "#F8FAFC";
        String bgTablePlot = dark ? "#101318" : "#F8FAFC";
        String bgRow = dark ? "#11141A" : "#FFFFFF";
        String bgRowHover = dark ? "#171B23" : "#F2F5F9";
        String bgRowSelected = dark ? "#1C282B" : "#E0F2FE";
        String bgNavActive = dark ? "#232833" : "#FFFFFF";

        String borderCard = dark ? "#232832" : "#DDE3EC";
        String borderControl = dark ? "#2A303C" : "#CBD5E1";
        String borderRow = dark ? "#1B1F28" : "#EDF1F6";

        String textPrimary = dark ? "#ECEFF4" : "#0F172A";
        String textSecondary = dark ? "#C4CAD4" : "#334155";
        String textMuted = dark ? "#8D95A3" : "#475569";
        String textEyebrow = dark ? "#6E7685" : "#64748B";

        String btnNeutralBg = dark ? "#191D25" : "#FFFFFF";
        String btnNeutralHover = dark ? "#212631" : "#F1F5F9";
        String btnNeutralText = dark ? "#D5DAE2" : "#1E293B";

        String btnActiveBg = dark ? "#132926" : "#ECFDF5";
        String btnActiveText = dark ? "#34D399" : "#047857";

        String btnDangerBg = dark ? "#231619" : "#FEF2F2";
        String btnDangerHover = dark ? "#2E1B1F" : "#FEE2E2";
        String btnDangerText = dark ? "#F87171" : "#B91C1C";

        String tagOkBg = dark ? "#112620" : "#DCFCE7";
        String tagOkText = dark ? "#34D399" : "#047857";

        String tagNeutralBg = dark ? "#1C2029" : "#EEF2F7";
        String tagNeutralText = dark ? "#949BA7" : "#475569";

        String tagWarnBg = dark ? "#292112" : "#FEF3C7";
        String tagWarnText = dark ? "#FBBF24" : "#B45309";

        String tagDangerBg = dark ? "#2B1619" : "#FEE2E2";
        String tagDangerText = dark ? "#F87171" : "#B91C1C";

        String sigInactive = dark ? "#2A303C" : "#CBD5E1";
        String sigOk = dark ? "#34D399" : "#059669";
        String sigWarn = dark ? "#FBBF24" : "#D97706";
        String sigDanger = dark ? "#F87171" : "#DC2626";

        String gridStroke = dark ? "#1D212B" : "#E2E8F0";

        String css = String.format("""
                .root, .app-shell {
                    -fx-background-color: %s;
                    -fx-font-family: "Segoe UI Variable Text", "Segoe UI", sans-serif;
                    -fx-font-size: 12.5px;
                }
                .edge-scroll, .edge-scroll > .viewport {
                    -fx-background-color: %s;
                    -fx-border-color: transparent;
                }
                .top-bar {
                    -fx-background-color: %s;
                }
                .hairline-divider {
                    -fx-background-color: %s;
                }
                .brand-wordmark {
                    -fx-font-family: "Bahnschrift", "Segoe UI Semibold", sans-serif;
                    -fx-font-size: 19px;
                    -fx-font-weight: bold;
                    -fx-text-fill: %s;
                }
                .brand-subtitle {
                    -fx-font-size: 11.5px;
                    -fx-text-fill: %s;
                }
                .nav-segmented {
                    -fx-background-color: %s;
                    -fx-background-radius: 6;
                    -fx-border-color: %s;
                    -fx-border-radius: 6;
                    -fx-padding: 3;
                }
                .nav-item {
                    -fx-background-color: transparent;
                    -fx-border-color: transparent;
                    -fx-background-radius: 4;
                    -fx-text-fill: %s;
                    -fx-font-size: 12px;
                    -fx-font-weight: bold;
                    -fx-padding: 5 11 5 11;
                    -fx-cursor: hand;
                }
                .nav-item:hover {
                    -fx-text-fill: %s;
                }
                .nav-item-active {
                    -fx-background-color: %s;
                    -fx-text-fill: %s;
                }
                .status-chip {
                    -fx-background-color: %s;
                    -fx-border-color: %s;
                    -fx-background-radius: 5;
                    -fx-border-radius: 5;
                    -fx-padding: 4 9 4 9;
                }
                .mono-status {
                    -fx-font-family: "Cascadia Mono", "Consolas", monospace;
                    -fx-font-size: 11px;
                    -fx-text-fill: %s;
                }
                .surface-card {
                    -fx-background-color: %s;
                    -fx-border-color: %s;
                    -fx-border-width: 1;
                    -fx-background-radius: 8;
                    -fx-border-radius: 8;
                }
                .eyebrow-label {
                    -fx-font-family: "Bahnschrift", "Segoe UI", sans-serif;
                    -fx-font-size: 11px;
                    -fx-font-weight: bold;
                    -fx-text-fill: %s;
                }
                .hero-heading {
                    -fx-font-family: "Bahnschrift", "Segoe UI Semibold", sans-serif;
                    -fx-font-size: 22px;
                    -fx-font-weight: bold;
                    -fx-text-fill: %s;
                }
                .section-heading {
                    -fx-font-family: "Bahnschrift", "Segoe UI Semibold", sans-serif;
                    -fx-font-size: 15px;
                    -fx-font-weight: bold;
                    -fx-text-fill: %s;
                }
                .item-heading {
                    -fx-font-weight: bold;
                    -fx-font-size: 13px;
                    -fx-text-fill: %s;
                }
                .primary-kpi-number {
                    -fx-font-family: "Bahnschrift", "Segoe UI Semibold", sans-serif;
                    -fx-font-size: 32px;
                    -fx-font-weight: bold;
                    -fx-text-fill: %s;
                }
                .kpi-unit {
                    -fx-font-size: 12.5px;
                    -fx-text-fill: %s;
                }
                .stat-caption {
                    -fx-font-size: 11px;
                    -fx-text-fill: %s;
                }
                .kpi-inline-base {
                    -fx-font-family: "Bahnschrift", "Segoe UI", sans-serif;
                    -fx-font-size: 18px;
                    -fx-font-weight: bold;
                }
                .kpi-inline-neutral { -fx-text-fill: %s; }
                .kpi-inline-ok { -fx-text-fill: %s; }
                .kpi-inline-danger { -fx-text-fill: %s; }
                .kpi-inline-brand { -fx-text-fill: #0D9488; }
                .mono-detail {
                    -fx-font-family: "Cascadia Mono", "Consolas", monospace;
                    -fx-font-size: 12px;
                    -fx-text-fill: %s;
                }
                .mono-muted {
                    -fx-font-family: "Cascadia Mono", "Consolas", monospace;
                    -fx-font-size: 11px;
                    -fx-text-fill: %s;
                }
                .muted-copy {
                    -fx-font-size: 12px;
                    -fx-text-fill: %s;
                }
                .step-number {
                    -fx-font-family: "Cascadia Mono", "Consolas", monospace;
                    -fx-font-size: 11.5px;
                    -fx-font-weight: bold;
                    -fx-text-fill: #0D9488;
                }
                .button {
                    -fx-cursor: hand;
                    -fx-background-radius: 6;
                    -fx-border-radius: 6;
                    -fx-padding: 6 12 6 12;
                    -fx-font-size: 12px;
                    -fx-font-weight: bold;
                }
                .btn-brand {
                    -fx-background-color: #0D9488;
                    -fx-border-color: transparent;
                    -fx-text-fill: #FFFFFF;
                }
                .btn-brand:hover {
                    -fx-background-color: #0F766E;
                }
                .btn-brand:disabled {
                    -fx-opacity: 0.45;
                }
                .btn-neutral {
                    -fx-background-color: %s;
                    -fx-border-color: %s;
                    -fx-text-fill: %s;
                }
                .btn-neutral:hover {
                    -fx-background-color: %s;
                }
                .btn-neutral:disabled {
                    -fx-opacity: 0.45;
                }
                .btn-neutral-active {
                    -fx-background-color: %s;
                    -fx-border-color: %s;
                    -fx-text-fill: %s;
                }
                .btn-subtle-danger {
                    -fx-background-color: %s;
                    -fx-border-color: %s;
                    -fx-text-fill: %s;
                }
                .btn-subtle-danger:hover {
                    -fx-background-color: %s;
                }
                .status-tag {
                    -fx-padding: 2 7 2 7;
                    -fx-background-radius: 4;
                    -fx-font-family: "Cascadia Mono", "Consolas", monospace;
                    -fx-font-size: 10.5px;
                    -fx-font-weight: bold;
                }
                .tag-ok { -fx-background-color: %s; -fx-text-fill: %s; }
                .tag-neutral { -fx-background-color: %s; -fx-text-fill: %s; }
                .tag-warn { -fx-background-color: %s; -fx-text-fill: %s; }
                .tag-danger { -fx-background-color: %s; -fx-text-fill: %s; }
                .sig-bar { -fx-background-radius: 1; }
                .sig-bar-inactive { -fx-background-color: %s; }
                .sig-bar-ok { -fx-background-color: %s; }
                .sig-bar-warn { -fx-background-color: %s; }
                .sig-bar-danger { -fx-background-color: %s; }
                .event-type-prevented {
                    -fx-font-weight: bold;
                    -fx-font-size: 12px;
                    -fx-text-fill: %s;
                }
                .event-type-alert {
                    -fx-font-weight: bold;
                    -fx-font-size: 12px;
                    -fx-text-fill: %s;
                }
                .separator > .line {
                    -fx-border-color: %s transparent transparent transparent;
                    -fx-border-width: 1;
                }
                .table-view {
                    -fx-background-color: %s;
                    -fx-border-color: %s;
                    -fx-border-radius: 6;
                    -fx-background-radius: 6;
                }
                .table-view .column-header-background,
                .table-view .column-header,
                .table-view .filler {
                    -fx-background-color: %s;
                    -fx-border-color: transparent transparent %s transparent;
                }
                .table-view .column-header .label {
                    -fx-text-fill: %s;
                    -fx-font-size: 11px;
                    -fx-font-weight: bold;
                    -fx-alignment: CENTER-LEFT;
                }
                .table-row-cell {
                    -fx-background-color: %s;
                    -fx-border-color: transparent transparent %s transparent;
                    -fx-cell-size: 34px;
                }
                .table-row-cell:hover {
                    -fx-background-color: %s;
                }
                .table-row-cell:selected {
                    -fx-background-color: %s;
                }
                .table-cell {
                    -fx-text-fill: %s;
                    -fx-font-size: 12px;
                    -fx-alignment: CENTER-LEFT;
                }
                .cell-mono-primary {
                    -fx-font-family: "Cascadia Mono", "Consolas", monospace;
                    -fx-font-size: 11.5px;
                    -fx-text-fill: %s;
                }
                .cell-mono-secondary {
                    -fx-font-family: "Cascadia Mono", "Consolas", monospace;
                    -fx-font-size: 11.5px;
                    -fx-text-fill: %s;
                }
                .list-view {
                    -fx-background-color: %s;
                    -fx-border-color: %s;
                    -fx-background-radius: 6;
                    -fx-border-radius: 6;
                }
                .list-cell {
                    -fx-background-color: transparent;
                    -fx-padding: 4 6 4 6;
                }
                .event-item-card {
                    -fx-background-color: %s;
                    -fx-border-color: %s;
                    -fx-background-radius: 4;
                    -fx-border-radius: 4;
                }
                .text-field, .combo-box {
                    -fx-background-color: %s;
                    -fx-border-color: %s;
                    -fx-border-radius: 6;
                    -fx-background-radius: 6;
                    -fx-text-fill: %s;
                    -fx-prompt-text-fill: %s;
                }
                .combo-box .list-cell {
                    -fx-text-fill: %s;
                    -fx-background-color: %s;
                }
                .serial-textarea, .text-area {
                    -fx-control-inner-background: %s;
                    -fx-background-color: %s;
                    -fx-text-fill: %s;
                    -fx-font-family: "Cascadia Mono", "Consolas", monospace;
                    -fx-font-size: 11.5px;
                    -fx-border-color: %s;
                    -fx-border-radius: 6;
                }
                .chart {
                    -fx-background-color: transparent;
                }
                .chart-plot-background {
                    -fx-background-color: %s;
                }
                .chart-vertical-grid-lines, .chart-horizontal-grid-lines {
                    -fx-stroke: %s;
                }
                .chart-title {
                    -fx-font-family: "Bahnschrift", "Segoe UI", sans-serif;
                    -fx-text-fill: %s;
                    -fx-font-size: 14px;
                    -fx-font-weight: bold;
                }
                .axis-label, .axis {
                    -fx-tick-label-fill: %s;
                    -fx-text-fill: %s;
                }
                .chart-pie-label {
                    -fx-fill: %s;
                    -fx-font-size: 11px;
                }
                .default-color0.chart-bar { -fx-bar-fill: #0D9488; }
                .default-color0.chart-series-line { -fx-stroke: #0D9488; -fx-stroke-width: 2px; }
                .default-color0.chart-line-symbol { -fx-background-color: #0D9488, %s; }
                """,
                bgCanvas, bgCanvas, bgTopBar, borderCard,
                textPrimary, textEyebrow,
                bgSubtle, borderCard, textMuted, textPrimary, bgNavActive, textPrimary,
                bgSubtle, borderCard, textSecondary,
                bgCard, borderCard,
                textEyebrow, textPrimary, textPrimary, textPrimary,
                textPrimary, textMuted, textEyebrow,
                textPrimary, sigOk, sigDanger,
                textSecondary, textEyebrow, textMuted,
                btnNeutralBg, borderControl, btnNeutralText, btnNeutralHover,
                btnActiveBg, borderControl, btnActiveText,
                btnDangerBg, borderControl, btnDangerText, btnDangerHover,
                tagOkBg, tagOkText, tagNeutralBg, tagNeutralText, tagWarnBg, tagWarnText, tagDangerBg, tagDangerText,
                sigInactive, sigOk, sigWarn, sigDanger,
                tagOkText, tagDangerText,
                borderCard,
                bgTablePlot, borderCard, bgSubtle, borderCard, textEyebrow,
                bgRow, borderRow, bgRowHover, bgRowSelected, textPrimary,
                textPrimary, textMuted,
                bgTablePlot, borderCard, bgInput, borderCard,
                bgInput, borderControl, textPrimary, textEyebrow, textPrimary, bgInput,
                bgTablePlot, bgTablePlot, textSecondary, borderCard,
                bgTablePlot, gridStroke, textPrimary, textEyebrow, textEyebrow, textSecondary, bgCard
        );
        String b64 = Base64.getEncoder().encodeToString(css.getBytes(StandardCharsets.UTF_8));
        return "data:text/css;base64," + b64;
    }

    // ==========================================
    // VIEW MODELS
    // ==========================================

    public static class ObservationRow {
        private final SimpleStringProperty observedAt;
        private final SimpleStringProperty ssid;
        private final SimpleStringProperty bssid;
        private final SimpleIntegerProperty rssi;
        private final SimpleIntegerProperty channel;
        private final SimpleStringProperty source;
        private final SimpleStringProperty detection;

        public ObservationRow(
                String observedAt,
                String ssid,
                String bssid,
                int rssi,
                int channel,
                String source,
                String detection) {
            this.observedAt = new SimpleStringProperty(observedAt);
            this.ssid = new SimpleStringProperty(ssid);
            this.bssid = new SimpleStringProperty(bssid);
            this.rssi = new SimpleIntegerProperty(rssi);
            this.channel = new SimpleIntegerProperty(channel);
            this.source = new SimpleStringProperty(source);
            this.detection = new SimpleStringProperty(detection);
        }

        public SimpleStringProperty observedAtProperty() { return observedAt; }
        public SimpleStringProperty ssidProperty() { return ssid; }
        public SimpleStringProperty bssidProperty() { return bssid; }
        public SimpleIntegerProperty rssiProperty() { return rssi; }
        public SimpleIntegerProperty channelProperty() { return channel; }
        public SimpleStringProperty sourceProperty() { return source; }
        public SimpleStringProperty detectionProperty() { return detection; }
    }

    public record SecurityEventItem(
            String eventType,
            String severity,
            String message,
            String ssid,
            String bssid,
            String createdAt
    ) {}

    public static class FleetDeviceRow {
        private final SimpleStringProperty deviceId;
        private final boolean local;
        private final SimpleStringProperty deviceName;
        private final SimpleStringProperty ip;
        private final SimpleStringProperty verdict;
        private final SimpleStringProperty ssid;
        private final SimpleStringProperty bssid;
        private final SimpleStringProperty policy;
        private final SimpleStringProperty lastAction;

        public FleetDeviceRow(
                String deviceId,
                boolean local,
                String deviceName,
                String ip,
                String verdict,
                String ssid,
                String bssid,
                String policy,
                String lastAction) {
            this.deviceId = new SimpleStringProperty(deviceId);
            this.local = local;
            this.deviceName = new SimpleStringProperty(deviceName);
            this.ip = new SimpleStringProperty(ip);
            this.verdict = new SimpleStringProperty(verdict);
            this.ssid = new SimpleStringProperty(ssid);
            this.bssid = new SimpleStringProperty(bssid);
            this.policy = new SimpleStringProperty(policy);
            this.lastAction = new SimpleStringProperty(lastAction);
        }

        public String getDeviceId() { return deviceId.get(); }
        public boolean isLocal() { return local; }
        public SimpleStringProperty deviceIdProperty() { return deviceId; }
        public SimpleStringProperty deviceNameProperty() { return deviceName; }
        public SimpleStringProperty ipProperty() { return ip; }
        public SimpleStringProperty verdictProperty() { return verdict; }
        public SimpleStringProperty ssidProperty() { return ssid; }
        public SimpleStringProperty bssidProperty() { return bssid; }
        public SimpleStringProperty policyProperty() { return policy; }
        public SimpleStringProperty lastActionProperty() { return lastAction; }
    }
}
