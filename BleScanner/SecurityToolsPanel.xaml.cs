using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using BleScanner.Security;
using Microsoft.Win32;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.GenericAttributeProfile;

namespace BleScanner;

public partial class SecurityToolsPanel : UserControl
{
    private BluetoothLEDevice? _device;
    private List<GattCharacteristic> _allCharacteristics = new();
    private readonly FuzzingEngine _fuzzingEngine = new();
    private readonly CharacteristicEnumerator _characteristicEnumerator = new();
    private readonly ReplayModule _replayModule = new();
    private readonly SecurityAnalyzer _securityAnalyzer = new();
    private readonly VulnerabilityScanner _vulnerabilityScanner = new();
    private SecurityAnalysisResult? _lastSecurityAnalysis;
    private VulnerabilityScanResult? _lastVulnScanResult;

    public ObservableCollection<GattTargetCharacteristic> TargetCharacteristics { get; } = new();
    public ObservableCollection<HiddenCharacteristic> DiscoveredCharacteristics { get; } = new();
    public ObservableCollection<CapturedPacket> CapturedPackets => _replayModule.CapturedPackets;

    public bool IsConnected => _device?.ConnectionStatus == Windows.Devices.Bluetooth.BluetoothConnectionStatus.Connected;

    public SecurityToolsPanel()
    {
        InitializeComponent();

        FuzzTargetCombo.ItemsSource = TargetCharacteristics;
        FuzzTargetCombo.DisplayMemberPath = "DisplayName";

        EnumResultsGrid.ItemsSource = DiscoveredCharacteristics;
        ReplayPacketsGrid.ItemsSource = CapturedPackets;

        SetupEventHandlers();
    }

    private void SetupEventHandlers()
    {
        _fuzzingEngine.OnFuzzResult += OnFuzzResult;
        _fuzzingEngine.OnDeviceCrash += OnDeviceCrash;
        _fuzzingEngine.OnLog += msg => AddFuzzLog(msg);
        _fuzzingEngine.OnProgress += OnFuzzProgress;
        _fuzzingEngine.OnStateChanged += OnFuzzStateChanged;

        _characteristicEnumerator.OnCharacteristicFound += OnCharacteristicFound;
        _characteristicEnumerator.OnLog += msg => Dispatcher.Invoke(() => { });
        _characteristicEnumerator.OnProgress += OnEnumProgress;
        _characteristicEnumerator.OnCompleted += OnEnumCompleted;

        _replayModule.OnPacketCaptured += OnPacketCaptured;
        _replayModule.OnLog += msg => Dispatcher.Invoke(() => { });
        _replayModule.OnCaptureStarted += OnCaptureStarted;
        _replayModule.OnCaptureStopped += OnCaptureStopped;
        _replayModule.OnReplayProgress += OnReplayProgress;
        _replayModule.OnReplayCompleted += OnReplayCompleted;

        _securityAnalyzer.OnLog += msg => Dispatcher.Invoke(() => { });
        _securityAnalyzer.OnAnalysisComplete += OnSecurityAnalysisComplete;

        _vulnerabilityScanner.OnVulnerabilityFound += OnVulnerabilityFound;
        _vulnerabilityScanner.OnLog += msg => Dispatcher.Invoke(() => { });
        _vulnerabilityScanner.OnProgress += OnVulnProgress;
        _vulnerabilityScanner.OnScanComplete += OnVulnScanComplete;

        EnumModeCombo.SelectionChanged += (s, e) =>
        {
            EnumCustomRangeGrid.Visibility = EnumModeCombo.SelectedIndex == 2
                ? Visibility.Visible
                : Visibility.Collapsed;
        };
    }

    public void SetDevice(BluetoothLEDevice? device, List<GattCharacteristic> characteristics)
    {
        _device = device;
        _allCharacteristics = characteristics;

        TargetCharacteristics.Clear();
        ReplayCharList.Items.Clear();

        foreach (var characteristic in characteristics)
        {
            var target = new GattTargetCharacteristic
            {
                Characteristic = characteristic,
                ServiceName = GetServiceName(characteristic.Service),
                ServiceUuid = characteristic.Service?.Uuid.ToString() ?? "",
                CharacteristicName = GetCharacteristicName(characteristic),
                CharacteristicUuid = characteristic.Uuid.ToString(),
                CanRead = characteristic.CharacteristicProperties.HasFlag(GattCharacteristicProperties.Read),
                CanWrite = characteristic.CharacteristicProperties.HasFlag(GattCharacteristicProperties.Write) ||
                          characteristic.CharacteristicProperties.HasFlag(GattCharacteristicProperties.WriteWithoutResponse),
                CanNotify = characteristic.CharacteristicProperties.HasFlag(GattCharacteristicProperties.Notify) ||
                           characteristic.CharacteristicProperties.HasFlag(GattCharacteristicProperties.Indicate)
            };

            TargetCharacteristics.Add(target);

            if (target.CanNotify)
            {
                ReplayCharList.Items.Add(new ListBoxItem
                {
                    Content = target.DisplayName,
                    Tag = characteristic
                });
            }
        }

        if (TargetCharacteristics.Count > 0)
        {
            FuzzTargetCombo.SelectedIndex = 0;
        }
    }

    #region Fuzzing Engine

    private void FuzzStart_Click(object sender, RoutedEventArgs e)
    {
        if (_device == null || FuzzTargetCombo.SelectedItem is not GattTargetCharacteristic target || target.Characteristic == null)
        {
            MessageBox.Show("Please select a target characteristic.", "Fuzzing", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        var config = new FuzzConfig
        {
            PayloadType = (FuzzPayloadType)FuzzPayloadTypeCombo.SelectedIndex,
            DelayBetweenWritesMs = int.TryParse(FuzzDelayTextBox.Text, out var delay) ? delay : 100,
            MaxIterations = int.TryParse(FuzzIterationsTextBox.Text, out var iter) ? iter : 100,
            AutoReconnect = FuzzAutoReconnectCheck.IsChecked ?? true
        };

        FuzzLogList.Items.Clear();
        _ = _fuzzingEngine.StartFuzzing(_device, target.Characteristic, config);
    }

    private void FuzzPause_Click(object sender, RoutedEventArgs e)
    {
        if (_fuzzingEngine.State == FuzzState.Running)
        {
            _fuzzingEngine.Pause();
            FuzzPauseButton.Content = "Resume";
        }
        else if (_fuzzingEngine.State == FuzzState.Paused)
        {
            _fuzzingEngine.Resume();
            FuzzPauseButton.Content = "Pause";
        }
    }

    private void FuzzStop_Click(object sender, RoutedEventArgs e)
    {
        _fuzzingEngine.Stop();
    }

    private void OnFuzzResult(FuzzResult result)
    {
        Dispatcher.Invoke(() =>
        {
            var status = result.Success ? "OK" : result.CausedDisconnect ? "DISCONNECT" : "FAIL";
            AddFuzzLog($"[{result.Iteration}] {status}: {result.PayloadHex[..Math.Min(30, result.PayloadHex.Length)]}...");
        });
    }

    private void OnDeviceCrash(string message)
    {
        Dispatcher.Invoke(() => AddFuzzLog($"CRASH: {message}"));
    }

    private void OnFuzzProgress(int current, int total)
    {
        Dispatcher.Invoke(() =>
        {
            FuzzProgressBar.Maximum = total;
            FuzzProgressBar.Value = current;
            FuzzProgressText.Text = $"Progress: {current}/{total}";
        });
    }

    private void OnFuzzStateChanged(FuzzState state)
    {
        Dispatcher.Invoke(() =>
        {
            var isRunning = state == FuzzState.Running || state == FuzzState.Paused;

            FuzzStartButton.Visibility = isRunning ? Visibility.Collapsed : Visibility.Visible;
            FuzzPauseButton.Visibility = isRunning ? Visibility.Visible : Visibility.Collapsed;
            FuzzStopButton.Visibility = isRunning ? Visibility.Visible : Visibility.Collapsed;
            FuzzProgressBar.Visibility = isRunning ? Visibility.Visible : Visibility.Collapsed;
            FuzzProgressText.Visibility = isRunning ? Visibility.Visible : Visibility.Collapsed;

            FuzzTargetCombo.IsEnabled = !isRunning;
            FuzzPayloadTypeCombo.IsEnabled = !isRunning;
        });
    }

    private void AddFuzzLog(string message)
    {
        Dispatcher.Invoke(() =>
        {
            FuzzLogList.Items.Add($"[{DateTime.Now:HH:mm:ss}] {message}");
            if (FuzzLogList.Items.Count > 500)
            {
                FuzzLogList.Items.RemoveAt(0);
            }
            FuzzLogList.ScrollIntoView(FuzzLogList.Items[^1]);
        });
    }

    #endregion

    #region Hidden Enumeration

    private void EnumStart_Click(object sender, RoutedEventArgs e)
    {
        if (_device == null)
        {
            MessageBox.Show("No device connected.", "Enumeration", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        DiscoveredCharacteristics.Clear();

        var config = new EnumerationConfig
        {
            Mode = (EnumerationMode)EnumModeCombo.SelectedIndex,
            SkipKnownHandles = false
        };

        if (config.Mode == EnumerationMode.CustomRange)
        {
            if (ushort.TryParse(EnumStartHandle.Text.Replace("0x", ""), System.Globalization.NumberStyles.HexNumber, null, out var start))
            {
                config.StartHandle = start;
            }
            if (ushort.TryParse(EnumEndHandle.Text.Replace("0x", ""), System.Globalization.NumberStyles.HexNumber, null, out var end))
            {
                config.EndHandle = end;
            }
        }

        EnumStartButton.Visibility = Visibility.Collapsed;
        EnumStopButton.Visibility = Visibility.Visible;
        EnumProgressBar.Visibility = Visibility.Visible;
        EnumProgressText.Visibility = Visibility.Visible;

        _ = _characteristicEnumerator.EnumerateHandles(_device, config);
    }

    private void EnumStop_Click(object sender, RoutedEventArgs e)
    {
        _characteristicEnumerator.Stop();
    }

    private void OnCharacteristicFound(HiddenCharacteristic characteristic)
    {
        Dispatcher.Invoke(() =>
        {
            DiscoveredCharacteristics.Add(characteristic);
        });
    }

    private void OnEnumProgress(ushort current, ushort total)
    {
        Dispatcher.Invoke(() =>
        {
            EnumProgressBar.Maximum = total;
            EnumProgressBar.Value = current;
            EnumProgressText.Text = $"Scanning handle 0x{current:X4} / 0x{total:X4}";
        });
    }

    private void OnEnumCompleted()
    {
        Dispatcher.Invoke(() =>
        {
            EnumStartButton.Visibility = Visibility.Visible;
            EnumStopButton.Visibility = Visibility.Collapsed;
            EnumProgressBar.Visibility = Visibility.Collapsed;
            EnumProgressText.Visibility = Visibility.Collapsed;
        });
    }

    #endregion

    #region Replay Module

    private void ReplayMode_Changed(object sender, RoutedEventArgs e)
    {
        if (ReplayCaptureMode?.IsChecked == true)
        {
            ReplayCapturePanel.Visibility = Visibility.Visible;
            ReplayPlaybackPanel.Visibility = Visibility.Collapsed;
        }
        else
        {
            ReplayCapturePanel.Visibility = Visibility.Collapsed;
            ReplayPlaybackPanel.Visibility = Visibility.Visible;
        }
    }

    private void ReplayCaptureStart_Click(object sender, RoutedEventArgs e)
    {
        if (_device == null)
        {
            MessageBox.Show("No device connected.", "Replay", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        var selectedChars = ReplayCharList.SelectedItems
            .OfType<ListBoxItem>()
            .Select(item => item.Tag as GattCharacteristic)
            .Where(c => c != null)
            .Cast<GattCharacteristic>()
            .ToList();

        if (selectedChars.Count == 0)
        {
            MessageBox.Show("Please select characteristics to monitor.", "Replay", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        _ = _replayModule.StartCapture(_device, selectedChars);
    }

    private void ReplayCaptureStop_Click(object sender, RoutedEventArgs e)
    {
        _replayModule.StopCapture();
    }

    private void ReplaySave_Click(object sender, RoutedEventArgs e)
    {
        var sessionManager = new SessionManager();
        var dialog = new SaveFileDialog
        {
            Filter = "JSON Files (*.json)|*.json",
            DefaultExt = ".json",
            FileName = $"replay_{DateTime.Now:yyyyMMdd_HHmmss}"
        };

        if (dialog.ShowDialog() == true)
        {
            sessionManager.SaveReplaySession(_replayModule.CurrentSession, dialog.FileName);
            MessageBox.Show("Session saved successfully.", "Replay", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }

    private void ReplayLoad_Click(object sender, RoutedEventArgs e)
    {
        var sessionManager = new SessionManager();
        var dialog = new OpenFileDialog
        {
            Filter = "JSON Files (*.json)|*.json",
            DefaultExt = ".json"
        };

        if (dialog.ShowDialog() == true)
        {
            var session = sessionManager.LoadReplaySession(dialog.FileName);
            if (session != null)
            {
                _replayModule.CapturedPackets.Clear();
                foreach (var packet in session.Packets)
                {
                    _replayModule.CapturedPackets.Add(packet);
                }
                MessageBox.Show($"Loaded {session.Packets.Count} packets.", "Replay", MessageBoxButton.OK, MessageBoxImage.Information);
            }
        }
    }

    private void ReplayStart_Click(object sender, RoutedEventArgs e)
    {
        if (_device == null)
        {
            MessageBox.Show("No device connected.", "Replay", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (_replayModule.CapturedPackets.Count == 0)
        {
            MessageBox.Show("No packets to replay. Capture or load a session first.", "Replay", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        var speedIndex = ReplaySpeedCombo.SelectedIndex;
        var config = new ReplayConfig
        {
            SpeedMultiplier = speedIndex switch
            {
                0 => 0.5,
                1 => 1.0,
                2 => 2.0,
                3 => 0.0,
                _ => 1.0
            }
        };

        _ = _replayModule.ReplayToDevice(_device, _replayModule.CurrentSession, config);
    }

    private void ReplayStopReplay_Click(object sender, RoutedEventArgs e)
    {
        _replayModule.StopReplay();
    }

    private void OnPacketCaptured(CapturedPacket packet)
    {
        Dispatcher.Invoke(() =>
        {
            ReplayPacketCount.Text = $" • {_replayModule.CapturedPackets.Count} packets";
        });
    }

    private void OnCaptureStarted()
    {
        Dispatcher.Invoke(() =>
        {
            ReplayCaptureStatus.Text = "Capturing...";
            ReplayCaptureStatus.Foreground = new SolidColorBrush(Color.FromRgb(34, 211, 238));
            ReplayCaptureStartButton.Visibility = Visibility.Collapsed;
            ReplayCaptureStopButton.Visibility = Visibility.Visible;
        });
    }

    private void OnCaptureStopped()
    {
        Dispatcher.Invoke(() =>
        {
            ReplayCaptureStatus.Text = "Stopped";
            ReplayCaptureStatus.Foreground = new SolidColorBrush(Color.FromRgb(148, 163, 184));
            ReplayCaptureStartButton.Visibility = Visibility.Visible;
            ReplayCaptureStopButton.Visibility = Visibility.Collapsed;
        });
    }

    private void OnReplayProgress(int current, int total)
    {
        Dispatcher.Invoke(() =>
        {
            ReplayProgressBar.Maximum = total;
            ReplayProgressBar.Value = current;
            ReplayProgressBar.Visibility = Visibility.Visible;
        });
    }

    private void OnReplayCompleted()
    {
        Dispatcher.Invoke(() =>
        {
            ReplayProgressBar.Visibility = Visibility.Collapsed;
            ReplayStartButton.Visibility = Visibility.Visible;
            ReplayStopReplayButton.Visibility = Visibility.Collapsed;
        });
    }

    #endregion

    #region Security Analysis

    private async void SecurityAnalyze_Click(object sender, RoutedEventArgs e)
    {
        if (_device == null)
        {
            MessageBox.Show("No device connected.", "Security Analysis", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        SecurityAnalyzeButton.IsEnabled = false;
        SecurityAnalyzeButton.Content = "Analyzing...";

        try
        {
            _lastSecurityAnalysis = await _securityAnalyzer.AnalyzeAsync(_device);
        }
        finally
        {
            SecurityAnalyzeButton.IsEnabled = true;
            SecurityAnalyzeButton.Content = "Run Analysis";
        }
    }

    private void OnSecurityAnalysisComplete(SecurityAnalysisResult result)
    {
        Dispatcher.Invoke(() =>
        {
            UpdateSecurityBadge(SecurityPairingBadge, SecurityPairingText, result.PairingModeText, result.PairingModeStatus);
            UpdateSecurityBadge(SecurityEncryptionBadge, SecurityEncryptionText, result.IsEncrypted ? "Encrypted" : "None", result.EncryptionStatus);
            UpdateSecurityBadge(SecurityMitmBadge, SecurityMitmText, result.IsMitmProtected ? "Protected" : "Vulnerable", result.MitmStatus);
            UpdateSecurityBadge(SecurityLescBadge, SecurityLescText, result.UsesSecureConnections ? "Yes" : "Legacy", result.SecureConnectionsStatus);
            UpdateSecurityBadge(SecurityBondedBadge, SecurityBondedText, result.IsBonded ? "Yes" : "No", result.IsBonded ? SecurityCheckResult.Secure : SecurityCheckResult.Warning);
            UpdateSecurityBadge(SecurityKeySizeBadge, SecurityKeySizeText, result.EncryptionKeySize > 0 ? $"{result.EncryptionKeySize} bytes" : "Unknown", result.KeySizeStatus);

            SecurityFlagsList.Items.Clear();
            foreach (var flag in result.RawFlags)
            {
                SecurityFlagsList.Items.Add($"{flag.Name}: {flag.Value}");
            }
        });
    }

    private void UpdateSecurityBadge(Border badge, TextBlock text, string value, SecurityCheckResult status)
    {
        text.Text = value;
        badge.Background = status switch
        {
            SecurityCheckResult.Secure => new SolidColorBrush(Color.FromRgb(20, 83, 45)),
            SecurityCheckResult.Warning => new SolidColorBrush(Color.FromRgb(120, 53, 15)),
            SecurityCheckResult.Vulnerable => new SolidColorBrush(Color.FromRgb(127, 29, 29)),
            _ => new SolidColorBrush(Color.FromRgb(30, 58, 95))
        };
    }

    #endregion

    #region Vulnerability Scanner

    private async void VulnScan_Click(object sender, RoutedEventArgs e)
    {
        if (_device == null)
        {
            MessageBox.Show("No device connected.", "Vulnerability Scan", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        VulnScanButton.Visibility = Visibility.Collapsed;
        VulnStopButton.Visibility = Visibility.Visible;
        VulnProgressBar.Visibility = Visibility.Visible;
        VulnProgressText.Visibility = Visibility.Visible;

        VulnProtocolList.Items.Clear();
        VulnSocList.Items.Clear();
        VulnImplList.Items.Clear();

        try
        {
            _lastVulnScanResult = await _vulnerabilityScanner.ScanDeviceAsync(_device, _lastSecurityAnalysis);
        }
        finally
        {
            VulnScanButton.Visibility = Visibility.Visible;
            VulnStopButton.Visibility = Visibility.Collapsed;
            VulnProgressBar.Visibility = Visibility.Collapsed;
            VulnProgressText.Visibility = Visibility.Collapsed;
        }
    }

    private void VulnStop_Click(object sender, RoutedEventArgs e)
    {
        _vulnerabilityScanner.Stop();
    }

    private void VulnExport_Click(object sender, RoutedEventArgs e)
    {
        if (_lastVulnScanResult == null)
        {
            MessageBox.Show("No scan results to export.", "Vulnerability Scan", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        var sessionManager = new SessionManager();
        var dialog = new SaveFileDialog
        {
            Filter = "HTML Report (*.html)|*.html|JSON (*.json)|*.json",
            DefaultExt = ".html",
            FileName = $"vuln_report_{DateTime.Now:yyyyMMdd_HHmmss}"
        };

        if (dialog.ShowDialog() == true)
        {
            if (dialog.FilterIndex == 1)
            {
                sessionManager.ExportVulnerabilityReportHtml(_lastVulnScanResult, dialog.FileName);
            }
            else
            {
                sessionManager.ExportVulnerabilityReportJson(_lastVulnScanResult, dialog.FileName);
            }
            MessageBox.Show("Report exported successfully.", "Vulnerability Scan", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }

    private void OnVulnerabilityFound(VulnerabilityInfo vuln)
    {
        Dispatcher.Invoke(() =>
        {
            var displayText = $"[{vuln.CveId}] {vuln.Name} ({vuln.SeverityText})";

            if (vuln.CveId.StartsWith("CVE-2019-19") || vuln.CveId.StartsWith("CVE-2020") || vuln.Name.Contains("SweynTooth"))
            {
                VulnSocList.Items.Add(displayText);
            }
            else if (vuln.CveId == "N/A")
            {
                VulnImplList.Items.Add(displayText);
            }
            else
            {
                VulnProtocolList.Items.Add(displayText);
            }
        });
    }

    private void OnVulnProgress(int current, int total)
    {
        Dispatcher.Invoke(() =>
        {
            VulnProgressBar.Maximum = total;
            VulnProgressBar.Value = current;
            VulnProgressText.Text = $"Checking {current}/{total}...";
        });
    }

    private void OnVulnScanComplete(VulnerabilityScanResult result)
    {
        Dispatcher.Invoke(() =>
        {
            VulnSummaryBorder.Visibility = Visibility.Visible;
            VulnExportButton.Visibility = Visibility.Visible;

            VulnSummaryText.Text = $"{result.TotalVulnerable} vulnerabilities found";
            VulnCriticalCount.Text = $"{result.CriticalCount} Critical";
            VulnHighCount.Text = $"{result.HighCount} High";
            VulnMediumCount.Text = $"{result.MediumCount} Medium";
            VulnLowCount.Text = $"{result.LowCount} Low";
        });
    }

    #endregion

    #region Helpers

    private static string GetServiceName(GattDeviceService? service)
    {
        if (service == null) return "Unknown Service";

        var uuid = service.Uuid;
        var wellKnown = new Dictionary<Guid, string>
        {
            { new Guid("00001800-0000-1000-8000-00805f9b34fb"), "Generic Access" },
            { new Guid("00001801-0000-1000-8000-00805f9b34fb"), "Generic Attribute" },
            { new Guid("0000180a-0000-1000-8000-00805f9b34fb"), "Device Information" },
            { new Guid("0000180f-0000-1000-8000-00805f9b34fb"), "Battery Service" },
            { new Guid("0000180d-0000-1000-8000-00805f9b34fb"), "Heart Rate" },
            { new Guid("00001809-0000-1000-8000-00805f9b34fb"), "Health Thermometer" },
        };

        if (wellKnown.TryGetValue(uuid, out var name))
        {
            return name;
        }

        var uuidStr = uuid.ToString().ToUpperInvariant();
        if (uuidStr.StartsWith("0000") && uuidStr.EndsWith("-0000-1000-8000-00805F9B34FB"))
        {
            return $"BT SIG 0x{uuidStr[4..8]}";
        }

        return uuidStr[..8];
    }

    private static string GetCharacteristicName(GattCharacteristic characteristic)
    {
        try
        {
            var userDescription = characteristic.UserDescription;
            if (!string.IsNullOrEmpty(userDescription))
            {
                return userDescription;
            }

            var uuid = characteristic.Uuid;

            var wellKnown = new Dictionary<Guid, string>
            {
                { new Guid("00002a00-0000-1000-8000-00805f9b34fb"), "Device Name" },
                { new Guid("00002a01-0000-1000-8000-00805f9b34fb"), "Appearance" },
                { new Guid("00002a19-0000-1000-8000-00805f9b34fb"), "Battery Level" },
                { new Guid("00002a29-0000-1000-8000-00805f9b34fb"), "Manufacturer Name" },
                { new Guid("00002a24-0000-1000-8000-00805f9b34fb"), "Model Number" },
                { new Guid("00002a25-0000-1000-8000-00805f9b34fb"), "Serial Number" },
                { new Guid("00002a26-0000-1000-8000-00805f9b34fb"), "Firmware Revision" },
                { new Guid("00002a27-0000-1000-8000-00805f9b34fb"), "Hardware Revision" },
                { new Guid("00002a28-0000-1000-8000-00805f9b34fb"), "Software Revision" },
                { new Guid("00002a37-0000-1000-8000-00805f9b34fb"), "Heart Rate Measurement" },
                { new Guid("00002a1c-0000-1000-8000-00805f9b34fb"), "Temperature Measurement" },
            };

            if (wellKnown.TryGetValue(uuid, out var name))
            {
                return name;
            }

            var uuidStr = uuid.ToString().ToUpperInvariant();
            if (uuidStr.StartsWith("0000") && uuidStr.EndsWith("-0000-1000-8000-00805F9B34FB"))
            {
                return $"0x{uuidStr[4..8]}";
            }

            return uuidStr[..8];
        }
        catch
        {
            return characteristic.Uuid.ToString()[..8];
        }
    }

    #endregion
}
