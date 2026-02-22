using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Runtime.InteropServices.WindowsRuntime;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.Advertisement;
using Windows.Devices.Bluetooth.GenericAttributeProfile;
using BleScanner.AppleContinuity;

namespace BleScanner;

public partial class DeviceDetailWindow : Window
{
    private readonly ulong _deviceAddress;
    private readonly string _deviceName;
    private BluetoothLEAdvertisementWatcher? _watcher;
    private BluetoothLEDevice? _connectedDevice;
    private readonly DispatcherTimer _graphTimer;
    private readonly DispatcherTimer _updateTimer;
    
    private readonly ConcurrentQueue<short> _rssiQueue = new();
    private readonly List<short> _rssiHistory = new(500);
    private readonly ObservableCollection<PacketInfo> _packets = new();
    private readonly ObservableCollection<ServiceUuidInfo> _serviceUuids = new();
    private readonly Dictionary<string, string> _gattSummary = new();
    
    private int _packetCount;
    private short _minRssi = short.MaxValue;
    private short _maxRssi = short.MinValue;
    private double _avgRssi;
    
    public Action<bool>? OnConnectionStateChanged { get; set; }
    
    private static readonly SolidColorBrush GraphLineBrush;
    private static readonly SolidColorBrush GraphFillBrush;
    private static readonly SolidColorBrush GridLineBrush;
    
    static DeviceDetailWindow()
    {
        GraphLineBrush = new SolidColorBrush(Color.FromRgb(59, 130, 246));
        GraphFillBrush = new SolidColorBrush(Color.FromArgb(50, 59, 130, 246));
        GridLineBrush = new SolidColorBrush(Color.FromArgb(30, 255, 255, 255));
        GraphLineBrush.Freeze();
        GraphFillBrush.Freeze();
        GridLineBrush.Freeze();
    }

    public DeviceDetailWindow(ulong deviceAddress, string deviceName, string deviceAddressStr)
    {
        InitializeComponent();
        
        _deviceAddress = deviceAddress;
        _deviceName = deviceName;
        
        DeviceNameText.Text = deviceName;
        DeviceAddressText.Text = deviceAddressStr;
        LocalNameValue.Text = deviceName;
        
        PacketListBox.ItemsSource = _packets;
        ServiceUuidsList.ItemsSource = _serviceUuids;
        
        _graphTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(50) };
        _graphTimer.Tick += GraphTimer_Tick;
        
        _updateTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(16) };
        _updateTimer.Tick += UpdateTimer_Tick;
        
        SignalGraph.SizeChanged += (s, e) => DrawGraph();
        
        StartMonitoring();
    }
    
    private void StartMonitoring()
    {
        _watcher = new BluetoothLEAdvertisementWatcher
        {
            ScanningMode = BluetoothLEScanningMode.Active
        };
        
        _watcher.SignalStrengthFilter.SamplingInterval = TimeSpan.Zero;
        _watcher.Received += Watcher_Received;
        _watcher.Start();
        
        _graphTimer.Start();
        _updateTimer.Start();
    }
    
    private void Watcher_Received(BluetoothLEAdvertisementWatcher sender, BluetoothLEAdvertisementReceivedEventArgs args)
    {
        if (args.BluetoothAddress != _deviceAddress) return;
        
        var rssi = args.RawSignalStrengthInDBm;
        _rssiQueue.Enqueue(rssi);
        
        Dispatcher.BeginInvoke(() => ProcessAdvertisement(args));
    }
    
    private void ProcessAdvertisement(BluetoothLEAdvertisementReceivedEventArgs args)
    {
        var rssi = args.RawSignalStrengthInDBm;
        var adv = args.Advertisement;
        
        CurrentRssiText.Text = $"{rssi} dBm";
        UpdateRssiIndicator(rssi);
        
        if (!string.IsNullOrEmpty(adv.LocalName))
        {
            LocalNameValue.Text = adv.LocalName;
        }
        
        var flags = adv.Flags;
        if (flags.HasValue)
        {
            FlagsValue.Text = flags.Value.ToString();
        }
        
        foreach (var section in adv.DataSections)
        {
            var data = section.Data.ToArray();
            var dataHex = BitConverter.ToString(data).Replace("-", " ");
            
            AddPacket("ADV", $"Type: 0x{section.DataType:X2} | {dataHex}");
            
            if (section.DataType == 0x0A && data.Length >= 1)
            {
                TxPowerValue.Text = $"{(sbyte)data[0]} dBm";
            }
            else if (section.DataType == 0x19 && data.Length >= 2)
            {
                var appearance = BitConverter.ToUInt16(data, 0);
                AppearanceValue.Text = GetAppearanceName(appearance);
            }
        }
        
        foreach (var mfgData in adv.ManufacturerData)
        {
            var companyId = mfgData.CompanyId;
            var data = mfgData.Data.ToArray();
            var dataHex = BitConverter.ToString(data).Replace("-", " ");
            
            ManufacturerName.Text = GetCompanyName(companyId);
            ManufacturerData.Text = dataHex;
            
            AddPacket("MFG", $"[{companyId:X4}] {dataHex}");
            
            if (AppleContinuity.AppleDecoder.IsAppleDevice(companyId))
            {
                UpdateAppleContinuityData(data);
            }
        }
        
        UpdateServiceUuids(adv);
    }
    
    private void UpdateServiceUuids(BluetoothLEAdvertisement adv)
    {
        var existingUuids = _serviceUuids.Select(s => s.Uuid).ToHashSet();
        
        foreach (var uuid in adv.ServiceUuids)
        {
            var uuidStr = uuid.ToString().ToUpper();
            if (!existingUuids.Contains(uuidStr))
            {
                _serviceUuids.Add(new ServiceUuidInfo
                {
                    Uuid = uuidStr,
                    Name = GetServiceName(uuid)
                });
                NoServicesText.Visibility = Visibility.Collapsed;
            }
        }
    }
    
    private void UpdateAppleContinuityData(byte[] data)
    {
        var appleData = AppleContinuity.AppleDecoder.Decode(data);
        if (appleData == null) return;
        
        AppleContinuityCard.Visibility = Visibility.Visible;
        
        AppleDeviceModel.Text = !string.IsNullOrEmpty(appleData.DeviceModel) && !appleData.DeviceModel.StartsWith("Unknown") 
            ? appleData.DeviceModel 
            : "Apple Device";
        
        if (appleData.IsScreenOn.HasValue)
        {
            AppleScreenStateRow.Visibility = Visibility.Visible;
            AppleScreenState.Text = appleData.IsScreenOn.Value ? "ON" : "OFF";
            ScreenStateIndicator.Fill = new SolidColorBrush(
                appleData.IsScreenOn.Value ? Color.FromRgb(34, 197, 94) : Color.FromRgb(100, 116, 139));
            
            if (appleData.IsScreenLocked.HasValue && appleData.IsScreenLocked.Value)
            {
                AppleScreenState.Text += " (Locked)";
            }
        }
        
        if (!string.IsNullOrEmpty(appleData.ActionDescription) && appleData.ActionDescription != "Idle")
        {
            AppleActivityRow.Visibility = Visibility.Visible;
            AppleActivity.Text = appleData.ActionDescription;
        }
        
        if (appleData.BatteryLevel.HasValue)
        {
            AppleBatteryRow.Visibility = Visibility.Visible;
            var batteryText = $"{appleData.BatteryLevel}%";
            if (appleData.IsCharging == true)
                batteryText += " (Charging)";
            AppleBatteryLevel.Text = batteryText;
        }
        
        if (appleData.BatteryLeftPod.HasValue || appleData.BatteryRightPod.HasValue)
        {
            AirPodsBatteryRow.Visibility = Visibility.Visible;
            
            if (appleData.BatteryLeftPod.HasValue)
            {
                var leftText = $"Left: {appleData.BatteryLeftPod * 10}%";
                if (appleData.IsLeftPodCharging == true) leftText += " ⚡";
                AirPodsLeftBattery.Text = leftText;
            }
            
            if (appleData.BatteryRightPod.HasValue)
            {
                var rightText = $"Right: {appleData.BatteryRightPod * 10}%";
                if (appleData.IsRightPodCharging == true) rightText += " ⚡";
                AirPodsRightBattery.Text = rightText;
            }
            
            if (appleData.BatteryCase.HasValue)
            {
                var caseText = $"Case: {appleData.BatteryCase * 10}%";
                if (appleData.IsCaseCharging == true) caseText += " ⚡";
                AirPodsCaseBattery.Text = caseText;
            }
        }
        
        if (appleData.IsLidOpen.HasValue)
        {
            AirPodsLidRow.Visibility = Visibility.Visible;
            AirPodsLidState.Text = appleData.IsLidOpen.Value ? "Open" : "Closed";
        }
        
        var features = new List<string>();
        if (appleData.IsSiriActive) features.Add("Siri Active");
        if (appleData.IsAirDropActive) features.Add("AirDrop");
        if (appleData.IsAirPlayActive) features.Add("AirPlay");
        if (appleData.IsFindMyDevice) features.Add("Find My");
        if (appleData.IsHomeKitDevice) features.Add("HomeKit");
        if (appleData.IsMagicSwitchActive) features.Add("Magic Switch");
        
        if (features.Count > 0)
        {
            AppleFeaturesRow.Visibility = Visibility.Visible;
            AppleFeatures.Text = string.Join(", ", features);
        }
        
        var messageTypeNames = appleData.MessageTypes
            .Select(t => t.ToString())
            .ToList();
        
        AppleMessageTypes.ItemsSource = messageTypeNames;
    }
    
    private void UpdateRssiIndicator(short rssi)
    {
        var color = rssi switch
        {
            > -50 => Color.FromRgb(34, 197, 94),
            > -70 => Color.FromRgb(245, 158, 11),
            > -85 => Color.FromRgb(249, 115, 22),
            _ => Color.FromRgb(239, 68, 68)
        };
        RssiIndicator.Fill = new SolidColorBrush(color);
    }
    
    private void AddPacket(string type, string data)
    {
        _packetCount++;
        
        var packet = new PacketInfo
        {
            Timestamp = DateTime.Now.ToString("HH:mm:ss.fff"),
            Type = type,
            Data = data
        };
        
        _packets.Add(packet);
        
        if (_packets.Count > 1000)
        {
            _packets.RemoveAt(0);
        }
        
        PacketCountText.Text = $"  |  {_packetCount} packets";
        
        if (AutoScrollCheckbox.IsChecked == true && PacketListBox.Items.Count > 0)
        {
            PacketListBox.ScrollIntoView(PacketListBox.Items[^1]);
        }
    }
    
    private void UpdateTimer_Tick(object? sender, EventArgs e)
    {
        while (_rssiQueue.TryDequeue(out var rssi))
        {
            _rssiHistory.Add(rssi);
            
            if (_rssiHistory.Count > 500)
            {
                _rssiHistory.RemoveAt(0);
            }
            
            if (rssi < _minRssi) _minRssi = rssi;
            if (rssi > _maxRssi) _maxRssi = rssi;
        }
        
        if (_rssiHistory.Count > 0)
        {
            _avgRssi = _rssiHistory.Average(r => r);
            GraphStatsText.Text = $"  |  Avg: {_avgRssi:F0} dBm  |  Min: {_minRssi} dBm  |  Max: {_maxRssi} dBm";
        }
    }
    
    private void GraphTimer_Tick(object? sender, EventArgs e)
    {
        DrawGraph();
    }
    
    private void DrawGraph()
    {
        SignalGraph.Children.Clear();
        
        var width = SignalGraph.ActualWidth;
        var height = SignalGraph.ActualHeight;
        
        if (width <= 0 || height <= 0 || _rssiHistory.Count < 2) return;
        
        for (int i = 1; i < 5; i++)
        {
            var y = height * i / 5;
            var gridLine = new Line
            {
                X1 = 0, Y1 = y, X2 = width, Y2 = y,
                Stroke = GridLineBrush,
                StrokeThickness = 1
            };
            SignalGraph.Children.Add(gridLine);
        }
        
        const double minDbm = -100;
        const double maxDbm = -20;
        var range = maxDbm - minDbm;
        
        var points = new PointCollection();
        var dataCount = _rssiHistory.Count;
        var step = Math.Max(1, dataCount / (int)width);
        
        for (int i = 0; i < dataCount; i += step)
        {
            var x = (double)i / dataCount * width;
            var normalized = (_rssiHistory[i] - minDbm) / range;
            var y = height - (normalized * height);
            points.Add(new Point(x, Math.Clamp(y, 0, height)));
        }
        
        if (points.Count < 2) return;
        
        var fillPoints = new PointCollection(points);
        fillPoints.Add(new Point(width, height));
        fillPoints.Add(new Point(0, height));
        
        var fillPolygon = new Polygon
        {
            Points = fillPoints,
            Fill = GraphFillBrush
        };
        SignalGraph.Children.Add(fillPolygon);
        
        var polyline = new Polyline
        {
            Points = points,
            Stroke = GraphLineBrush,
            StrokeThickness = 2,
            StrokeLineJoin = PenLineJoin.Round
        };
        SignalGraph.Children.Add(polyline);
        
        if (points.Count > 0)
        {
            var lastPoint = points[^1];
            var dot = new Ellipse
            {
                Width = 8,
                Height = 8,
                Fill = GraphLineBrush
            };
            Canvas.SetLeft(dot, lastPoint.X - 4);
            Canvas.SetTop(dot, lastPoint.Y - 4);
            SignalGraph.Children.Add(dot);
        }
    }
    
    private async void ConnectButton_Click(object sender, RoutedEventArgs e)
    {
        if (_connectedDevice != null)
        {
            Disconnect();
            return;
        }
        
        ConnectButton.IsEnabled = false;
        ConnectButton.Content = "Connecting...";
        GattServicesCard.Visibility = Visibility.Visible;
        GattStatusText.Text = "Connecting...";
        
        try
        {
            _connectedDevice = await BluetoothLEDevice.FromBluetoothAddressAsync(_deviceAddress);
            
            if (_connectedDevice == null)
            {
                GattStatusText.Text = "Failed to connect - device not found";
                ConnectButton.Content = "Connect";
                ConnectButton.IsEnabled = true;
                return;
            }
            
            _connectedDevice.ConnectionStatusChanged += Device_ConnectionStatusChanged;
            
            ConnectedBadge.Visibility = Visibility.Visible;
            ConnectButton.Content = "Disconnect";
            ConnectButton.IsEnabled = true;
            
            // Notify parent to pause scanning for better GATT performance
            OnConnectionStateChanged?.Invoke(true);
            
            await DiscoverGattServices();
        }
        catch (Exception ex)
        {
            GattStatusText.Text = $"Connection failed: {ex.Message}";
            ConnectButton.Content = "Connect";
            ConnectButton.IsEnabled = true;
        }
    }
    
    private void Device_ConnectionStatusChanged(BluetoothLEDevice sender, object args)
    {
        Dispatcher.BeginInvoke(() =>
        {
            if (sender.ConnectionStatus == BluetoothConnectionStatus.Disconnected)
            {
                ConnectedBadge.Visibility = Visibility.Collapsed;
                ConnectButton.Content = "Connect";
                GattStatusText.Text = "Disconnected";
                AddPacket("SYS", "Device disconnected");
                
                // Notify parent to resume scanning
                OnConnectionStateChanged?.Invoke(false);
            }
        });
    }
    
    private readonly ObservableCollection<GattServiceViewModel> _gattServices = new();
    
    private async Task DiscoverGattServices()
    {
        GattStatusText.Text = "Discovering...";
        _gattServices.Clear();
        GattServicesList.ItemsSource = _gattServices;
        
        try
        {
            var servicesResult = await _connectedDevice!.GetGattServicesAsync(BluetoothCacheMode.Uncached);
            
            if (servicesResult.Status != GattCommunicationStatus.Success)
            {
                GattStatusText.Text = $"Failed: {servicesResult.Status}";
                return;
            }
            
            GattStatusText.Text = $"{servicesResult.Services.Count} services";
            
            foreach (var service in servicesResult.Services)
            {
                var serviceName = GetServiceName(service.Uuid);
                var serviceVm = new GattServiceViewModel
                {
                    ServiceName = serviceName,
                    ServiceUuid = service.Uuid.ToString().ToUpperInvariant(),
                    Service = service
                };
                
                AddPacket("GATT", $"Service: {serviceName}");
                
                try
                {
                    var charsResult = await service.GetCharacteristicsAsync(BluetoothCacheMode.Uncached);
                    
                    if (charsResult.Status == GattCommunicationStatus.Success)
                    {
                        foreach (var characteristic in charsResult.Characteristics)
                        {
                            var charName = GetCharacteristicName(characteristic.Uuid);
                            var props = characteristic.CharacteristicProperties;
                            
                            var charVm = new GattCharacteristicViewModel
                            {
                                CharName = charName,
                                CharUuid = characteristic.Uuid.ToString().ToUpperInvariant(),
                                Characteristic = characteristic,
                                CanRead = props.HasFlag(GattCharacteristicProperties.Read),
                                CanWrite = props.HasFlag(GattCharacteristicProperties.Write),
                                CanWriteNoResponse = props.HasFlag(GattCharacteristicProperties.WriteWithoutResponse),
                                CanNotify = props.HasFlag(GattCharacteristicProperties.Notify),
                                CanIndicate = props.HasFlag(GattCharacteristicProperties.Indicate),
                                ParseValueFunc = data => ParseCharacteristicValue(characteristic.Uuid, data)
                            };
                            
                            if (charVm.CanRead)
                            {
                                try
                                {
                                    var readResult = await characteristic.ReadValueAsync(BluetoothCacheMode.Uncached);
                                    if (readResult.Status == GattCommunicationStatus.Success)
                                    {
                                        var data = readResult.Value.ToArray();
                                        charVm.UpdateValue(data);
                                        UpdateGattSummary(characteristic.Uuid, charVm.ParsedValue);
                                        AddPacket("READ", $"{charName}: {charVm.ParsedValue}");
                                    }
                                }
                                catch { }
                            }
                            
                            serviceVm.Characteristics.Add(charVm);
                        }
                    }
                }
                catch { }
                
                _gattServices.Add(serviceVm);
            }
            
            if (_securityPanelVisible)
            {
                UpdateSecurityPanelDevice();
            }
        }
        catch (Exception ex)
        {
            GattStatusText.Text = $"Error: {ex.Message}";
        }
    }
    
    private async void ReadCharacteristic_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button btn && btn.Tag is GattCharacteristicViewModel charVm)
        {
            try
            {
                var readResult = await charVm.Characteristic.ReadValueAsync(BluetoothCacheMode.Uncached);
                if (readResult.Status == GattCommunicationStatus.Success)
                {
                    var data = readResult.Value.ToArray();
                    charVm.UpdateValue(data);
                    AddPacket("READ", $"{charVm.CharName}: {charVm.ParsedValue}");
                }
                else
                {
                    AddPacket("ERR", $"Read failed: {readResult.Status}");
                }
            }
            catch (Exception ex)
            {
                AddPacket("ERR", $"Read error: {ex.Message}");
            }
        }
    }
    
    private async void WriteCharacteristic_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button btn && btn.Tag is GattCharacteristicViewModel charVm)
        {
            try
            {
                byte[] dataToWrite;
                
                if (charVm.WriteMode == 1) // Hex mode
                {
                    var hexStr = charVm.WriteValue.Replace(" ", "").Replace("-", "");
                    if (hexStr.Length % 2 != 0)
                    {
                        charVm.WriteStatus = "Invalid hex (odd length)";
                        charVm.WriteStatusColor = new SolidColorBrush(Color.FromRgb(239, 68, 68));
                        return;
                    }
                    
                    dataToWrite = new byte[hexStr.Length / 2];
                    for (int i = 0; i < dataToWrite.Length; i++)
                    {
                        dataToWrite[i] = Convert.ToByte(hexStr.Substring(i * 2, 2), 16);
                    }
                }
                else // Text mode
                {
                    dataToWrite = System.Text.Encoding.UTF8.GetBytes(charVm.WriteValue);
                }
                
                var writer = new Windows.Storage.Streams.DataWriter();
                writer.WriteBytes(dataToWrite);
                var buffer = writer.DetachBuffer();
                
                GattCommunicationStatus status;
                
                if (charVm.CanWrite)
                {
                    status = await charVm.Characteristic.WriteValueAsync(buffer, GattWriteOption.WriteWithResponse);
                }
                else
                {
                    status = await charVm.Characteristic.WriteValueAsync(buffer, GattWriteOption.WriteWithoutResponse);
                }
                
                if (status == GattCommunicationStatus.Success)
                {
                    charVm.WriteStatus = "Write successful";
                    charVm.WriteStatusColor = new SolidColorBrush(Color.FromRgb(34, 197, 94));
                    AddPacket("WRITE", $"{charVm.CharName}: {BitConverter.ToString(dataToWrite)}");
                    
                    // Read back the value if possible
                    if (charVm.CanRead)
                    {
                        await Task.Delay(100);
                        var readResult = await charVm.Characteristic.ReadValueAsync(BluetoothCacheMode.Uncached);
                        if (readResult.Status == GattCommunicationStatus.Success)
                        {
                            charVm.UpdateValue(readResult.Value.ToArray());
                        }
                    }
                }
                else
                {
                    charVm.WriteStatus = $"Write failed: {status}";
                    charVm.WriteStatusColor = new SolidColorBrush(Color.FromRgb(239, 68, 68));
                }
            }
            catch (Exception ex)
            {
                charVm.WriteStatus = $"Error: {ex.Message}";
                charVm.WriteStatusColor = new SolidColorBrush(Color.FromRgb(239, 68, 68));
                AddPacket("ERR", $"Write error: {ex.Message}");
            }
        }
    }
    
    private async void ToggleNotify_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button btn && btn.Tag is GattCharacteristicViewModel charVm)
        {
            try
            {
                if (charVm.IsNotifying)
                {
                    // Unsubscribe
                    charVm.Characteristic.ValueChanged -= charVm.OnValueChanged;
                    var status = await charVm.Characteristic.WriteClientCharacteristicConfigurationDescriptorAsync(
                        GattClientCharacteristicConfigurationDescriptorValue.None);
                    
                    if (status == GattCommunicationStatus.Success)
                    {
                        charVm.IsNotifying = false;
                        AddPacket("NOTIFY", $"{charVm.CharName}: Unsubscribed");
                    }
                }
                else
                {
                    // Subscribe
                    var cccdValue = charVm.CanNotify 
                        ? GattClientCharacteristicConfigurationDescriptorValue.Notify
                        : GattClientCharacteristicConfigurationDescriptorValue.Indicate;
                    
                    var status = await charVm.Characteristic.WriteClientCharacteristicConfigurationDescriptorAsync(cccdValue);
                    
                    if (status == GattCommunicationStatus.Success)
                    {
                        charVm.Characteristic.ValueChanged += charVm.OnValueChanged;
                        charVm.IsNotifying = true;
                        AddPacket("NOTIFY", $"{charVm.CharName}: Subscribed");
                    }
                    else
                    {
                        AddPacket("ERR", $"Subscribe failed: {status}");
                    }
                }
            }
            catch (Exception ex)
            {
                AddPacket("ERR", $"Notify error: {ex.Message}");
            }
        }
    }
    
    private void Disconnect()
    {
        if (_connectedDevice != null)
        {
            _connectedDevice.ConnectionStatusChanged -= Device_ConnectionStatusChanged;
            _connectedDevice.Dispose();
            _connectedDevice = null;
            
            // Notify parent to resume scanning
            OnConnectionStateChanged?.Invoke(false);
        }
        
        ConnectedBadge.Visibility = Visibility.Collapsed;
        ConnectButton.Content = "Connect";
        GattStatusText.Text = "Disconnected";
        AddPacket("SYS", "Disconnected by user");
    }
    
    private string? ParseCharacteristicValue(Guid uuid, byte[] data)
    {
        if (data == null || data.Length == 0) return null;
        
        var uuidStr = uuid.ToString().ToUpperInvariant();
        
        // Standard GATT Characteristics
        return uuidStr switch
        {
            // Device Name (0x2A00)
            "00002A00-0000-1000-8000-00805F9B34FB" => System.Text.Encoding.UTF8.GetString(data).TrimEnd('\0'),
            
            // Appearance (0x2A01)
            "00002A01-0000-1000-8000-00805F9B34FB" when data.Length >= 2 => 
                GetAppearanceName(BitConverter.ToUInt16(data, 0)),
            
            // Manufacturer Name String (0x2A29)
            "00002A29-0000-1000-8000-00805F9B34FB" => System.Text.Encoding.UTF8.GetString(data).TrimEnd('\0'),
            
            // Model Number String (0x2A24)
            "00002A24-0000-1000-8000-00805F9B34FB" => System.Text.Encoding.UTF8.GetString(data).TrimEnd('\0'),
            
            // Serial Number String (0x2A25)
            "00002A25-0000-1000-8000-00805F9B34FB" => System.Text.Encoding.UTF8.GetString(data).TrimEnd('\0'),
            
            // Hardware Revision String (0x2A27)
            "00002A27-0000-1000-8000-00805F9B34FB" => System.Text.Encoding.UTF8.GetString(data).TrimEnd('\0'),
            
            // Firmware Revision String (0x2A26)
            "00002A26-0000-1000-8000-00805F9B34FB" => System.Text.Encoding.UTF8.GetString(data).TrimEnd('\0'),
            
            // Software Revision String (0x2A28)
            "00002A28-0000-1000-8000-00805F9B34FB" => System.Text.Encoding.UTF8.GetString(data).TrimEnd('\0'),
            
            // System ID (0x2A23)
            "00002A23-0000-1000-8000-00805F9B34FB" => BitConverter.ToString(data).Replace("-", ":"),
            
            // Battery Level (0x2A19)
            "00002A19-0000-1000-8000-00805F9B34FB" when data.Length >= 1 => $"{data[0]}%",
            
            // Battery Power State (0x2A1A)
            "00002A1A-0000-1000-8000-00805F9B34FB" when data.Length >= 1 => ParseBatteryPowerState(data[0]),
            
            // TX Power Level (0x2A07)
            "00002A07-0000-1000-8000-00805F9B34FB" when data.Length >= 1 => $"{(sbyte)data[0]} dBm",
            
            // Current Time (0x2A2B)
            "00002A2B-0000-1000-8000-00805F9B34FB" when data.Length >= 7 => ParseCurrentTime(data),
            
            // Local Time Information (0x2A0F)
            "00002A0F-0000-1000-8000-00805F9B34FB" when data.Length >= 2 => ParseLocalTimeInfo(data),
            
            // Heart Rate Measurement (0x2A37)
            "00002A37-0000-1000-8000-00805F9B34FB" when data.Length >= 2 => ParseHeartRate(data),
            
            // Temperature (0x2A6E)
            "00002A6E-0000-1000-8000-00805F9B34FB" when data.Length >= 2 => 
                $"{BitConverter.ToInt16(data, 0) / 100.0:F1}°C",
            
            // Humidity (0x2A6F)
            "00002A6F-0000-1000-8000-00805F9B34FB" when data.Length >= 2 => 
                $"{BitConverter.ToUInt16(data, 0) / 100.0:F1}%",
            
            // PnP ID (0x2A50)
            "00002A50-0000-1000-8000-00805F9B34FB" when data.Length >= 7 => ParsePnPId(data),
            
            // Try to parse as UTF-8 string if it looks like text
            _ => TryParseAsString(data)
        };
    }
    
    private static string? TryParseAsString(byte[] data)
    {
        if (data.All(b => b == 0)) return "(empty)";
        
        // Check if it looks like printable ASCII/UTF-8
        if (data.All(b => b >= 32 && b < 127 || b == 0))
        {
            var str = System.Text.Encoding.UTF8.GetString(data).TrimEnd('\0');
            if (!string.IsNullOrWhiteSpace(str))
                return $"\"{str}\"";
        }
        
        // For short data, show as formatted value
        return data.Length switch
        {
            1 => $"0x{data[0]:X2} ({data[0]})",
            2 => $"0x{BitConverter.ToUInt16(data, 0):X4} ({BitConverter.ToUInt16(data, 0)})",
            4 => $"0x{BitConverter.ToUInt32(data, 0):X8}",
            _ => null // Fall back to hex display
        };
    }
    
    private static string ParseBatteryPowerState(byte state)
    {
        var charging = (state & 0x03) switch
        {
            0 => "Unknown",
            1 => "Not Charging",
            2 => "Charging",
            3 => "Not Chargeable",
            _ => "Unknown"
        };
        
        var discharging = ((state >> 2) & 0x03) switch
        {
            0 => "",
            1 => ", Not Discharging",
            2 => ", Discharging",
            3 => ", Unknown",
            _ => ""
        };
        
        return charging + discharging;
    }
    
    private static string ParseCurrentTime(byte[] data)
    {
        try
        {
            var year = BitConverter.ToUInt16(data, 0);
            var month = data[2];
            var day = data[3];
            var hour = data[4];
            var minute = data[5];
            var second = data[6];
            
            return $"{year:D4}-{month:D2}-{day:D2} {hour:D2}:{minute:D2}:{second:D2}";
        }
        catch
        {
            return "Invalid time data";
        }
    }
    
    private static string ParseLocalTimeInfo(byte[] data)
    {
        var offset = (sbyte)data[0];
        var dst = data[1];
        
        var offsetHours = offset * 0.25;
        var dstStr = dst switch
        {
            0 => "Standard Time",
            4 => "Half Hour DST",
            8 => "DST",
            255 => "Unknown",
            _ => $"DST({dst})"
        };
        
        return $"UTC{(offsetHours >= 0 ? "+" : "")}{offsetHours:F1}h, {dstStr}";
    }
    
    private static string ParseHeartRate(byte[] data)
    {
        var flags = data[0];
        var is16Bit = (flags & 0x01) != 0;
        var hr = is16Bit && data.Length >= 3 
            ? BitConverter.ToUInt16(data, 1) 
            : data[1];
        
        return $"{hr} BPM";
    }
    
    private static string ParsePnPId(byte[] data)
    {
        var vendorIdSource = data[0] switch
        {
            1 => "Bluetooth SIG",
            2 => "USB IF",
            _ => $"Unknown({data[0]})"
        };
        var vendorId = BitConverter.ToUInt16(data, 1);
        var productId = BitConverter.ToUInt16(data, 3);
        var version = BitConverter.ToUInt16(data, 5);
        
        return $"{vendorIdSource}, VID:0x{vendorId:X4}, PID:0x{productId:X4}, Ver:{version}";
    }
    
    private void UpdateGattSummary(Guid uuid, string value)
    {
        var uuidStr = uuid.ToString().ToUpperInvariant();
        var key = uuidStr switch
        {
            "00002A00-0000-1000-8000-00805F9B34FB" => "Device Name",
            "00002A29-0000-1000-8000-00805F9B34FB" => "Manufacturer",
            "00002A24-0000-1000-8000-00805F9B34FB" => "Model",
            "00002A25-0000-1000-8000-00805F9B34FB" => "Serial Number",
            "00002A26-0000-1000-8000-00805F9B34FB" => "Firmware",
            "00002A27-0000-1000-8000-00805F9B34FB" => "Hardware",
            "00002A28-0000-1000-8000-00805F9B34FB" => "Software",
            "00002A19-0000-1000-8000-00805F9B34FB" => "Battery",
            _ => null
        };
        
        if (key != null)
        {
            _gattSummary[key] = value;
            UpdateGattSummaryPanel();
        }
    }
    
    private void UpdateGattSummaryPanel()
    {
        if (_gattSummary.Count == 0)
        {
            GattSummaryPanel.Visibility = Visibility.Collapsed;
            return;
        }
        
        GattSummaryPanel.Visibility = Visibility.Visible;
        GattSummaryItems.ItemsSource = _gattSummary.Select(kvp => new GattSummaryItem
        {
            Label = kvp.Key,
            Value = kvp.Value
        }).ToList();
    }
    
    private void ClearPacketsButton_Click(object sender, RoutedEventArgs e)
    {
        _packets.Clear();
        _packetCount = 0;
        PacketCountText.Text = "  |  0 packets";
    }
    
    private bool _securityPanelVisible;
    
    private void SecurityToolsToggle_Click(object sender, RoutedEventArgs e)
    {
        _securityPanelVisible = !_securityPanelVisible;
        
        if (_securityPanelVisible)
        {
            SecurityPanelColumn.Width = new GridLength(400);
            SecurityPanelBorder.Visibility = Visibility.Visible;
            SecurityToolsToggle.Style = (Style)FindResource("DangerButtonActive");
            
            UpdateSecurityPanelDevice();
        }
        else
        {
            SecurityPanelColumn.Width = new GridLength(0);
            SecurityPanelBorder.Visibility = Visibility.Collapsed;
            SecurityToolsToggle.Style = (Style)FindResource("DangerButton");
        }
    }
    
    private void UpdateSecurityPanelDevice()
    {
        if (_connectedDevice != null)
        {
            var allCharacteristics = _gattServices
                .SelectMany(s => s.Characteristics)
                .Where(c => c.Characteristic != null)
                .Select(c => c.Characteristic!)
                .ToList();
            
            SecurityToolsPanel.SetDevice(_connectedDevice, allCharacteristics);
        }
    }
    
    private void CloseButton_Click(object sender, RoutedEventArgs e)
    {
        Close();
    }
    
    protected override void OnClosing(CancelEventArgs e)
    {
        _graphTimer.Stop();
        _updateTimer.Stop();
        
        if (_watcher != null)
        {
            _watcher.Stop();
            _watcher.Received -= Watcher_Received;
        }
        
        Disconnect();
        
        base.OnClosing(e);
    }
    
    private static string GetPropertiesString(GattCharacteristicProperties props)
    {
        var parts = new List<string>();
        if (props.HasFlag(GattCharacteristicProperties.Read)) parts.Add("R");
        if (props.HasFlag(GattCharacteristicProperties.Write)) parts.Add("W");
        if (props.HasFlag(GattCharacteristicProperties.WriteWithoutResponse)) parts.Add("WNR");
        if (props.HasFlag(GattCharacteristicProperties.Notify)) parts.Add("N");
        if (props.HasFlag(GattCharacteristicProperties.Indicate)) parts.Add("I");
        return string.Join(",", parts);
    }
    
    private static string GetCompanyName(ushort companyId) => companyId switch
    {
        0x004C => "Apple Inc.",
        0x0006 => "Microsoft",
        0x00E0 => "Google",
        0x0075 => "Samsung",
        0x0059 => "Nordic Semiconductor",
        0x000D => "Texas Instruments",
        0x0002 => "Intel Corp.",
        0x0001 => "Nokia",
        0x0087 => "Garmin",
        0x00D2 => "Fitbit",
        0x010F => "Xiaomi",
        0x0157 => "Huawei",
        0x02FF => "Facebook",
        0x038F => "Tile Inc.",
        _ => $"Unknown (0x{companyId:X4})"
    };
    
    private static string GetServiceName(Guid uuid)
    {
        var shortUuid = (uuid.ToString().Substring(4, 4)).ToUpper();
        return shortUuid switch
        {
            "1800" => "Generic Access",
            "1801" => "Generic Attribute",
            "1802" => "Immediate Alert",
            "1803" => "Link Loss",
            "1804" => "Tx Power",
            "1805" => "Current Time",
            "1806" => "Reference Time Update",
            "1807" => "Next DST Change",
            "1808" => "Glucose",
            "1809" => "Health Thermometer",
            "180A" => "Device Information",
            "180D" => "Heart Rate",
            "180E" => "Phone Alert Status",
            "180F" => "Battery Service",
            "1810" => "Blood Pressure",
            "1811" => "Alert Notification",
            "1812" => "Human Interface Device",
            "1813" => "Scan Parameters",
            "1814" => "Running Speed and Cadence",
            "1815" => "Automation IO",
            "1816" => "Cycling Speed and Cadence",
            "1818" => "Cycling Power",
            "1819" => "Location and Navigation",
            "181A" => "Environmental Sensing",
            "181B" => "Body Composition",
            "181C" => "User Data",
            "181D" => "Weight Scale",
            "181E" => "Bond Management",
            "181F" => "Continuous Glucose Monitoring",
            "FE9F" => "Google Nearby",
            "FEAA" => "Eddystone",
            _ => uuid.ToString().ToUpper()
        };
    }
    
    private static string GetCharacteristicName(Guid uuid)
    {
        var shortUuid = (uuid.ToString().Substring(4, 4)).ToUpper();
        return shortUuid switch
        {
            "2A00" => "Device Name",
            "2A01" => "Appearance",
            "2A02" => "Peripheral Privacy Flag",
            "2A04" => "Peripheral Preferred Connection Parameters",
            "2A05" => "Service Changed",
            "2A19" => "Battery Level",
            "2A23" => "System ID",
            "2A24" => "Model Number String",
            "2A25" => "Serial Number String",
            "2A26" => "Firmware Revision String",
            "2A27" => "Hardware Revision String",
            "2A28" => "Software Revision String",
            "2A29" => "Manufacturer Name String",
            "2A2A" => "IEEE Regulatory Cert",
            "2A37" => "Heart Rate Measurement",
            "2A38" => "Body Sensor Location",
            "2A39" => "Heart Rate Control Point",
            "2A4D" => "Report",
            "2A4E" => "Protocol Mode",
            "2A6E" => "Temperature",
            "2A6F" => "Humidity",
            _ => uuid.ToString().Substring(4, 4).ToUpper()
        };
    }
    
    private static string GetAppearanceName(ushort appearance) => appearance switch
    {
        0 => "Unknown",
        64 => "Phone",
        128 => "Computer",
        192 => "Watch",
        193 => "Sports Watch",
        256 => "Clock",
        320 => "Display",
        384 => "Remote Control",
        448 => "Eye Glasses",
        512 => "Tag",
        576 => "Keyring",
        640 => "Media Player",
        704 => "Barcode Scanner",
        768 => "Thermometer",
        832 => "Heart Rate Sensor",
        896 => "Blood Pressure",
        960 => "HID",
        961 => "Keyboard",
        962 => "Mouse",
        963 => "Joystick",
        964 => "Gamepad",
        _ => $"0x{appearance:X4}"
    };
}

public class PacketInfo
{
    public string Timestamp { get; set; } = "";
    public string Type { get; set; } = "";
    public string Data { get; set; } = "";
}

public class ServiceUuidInfo
{
    public string Uuid { get; set; } = "";
    public string Name { get; set; } = "";
}

public class GattSummaryItem
{
    public string Label { get; set; } = "";
    public string Value { get; set; } = "";
}

public class GattServiceViewModel
{
    public string ServiceName { get; set; } = "";
    public string ServiceUuid { get; set; } = "";
    public GattDeviceService? Service { get; set; }
    public ObservableCollection<GattCharacteristicViewModel> Characteristics { get; } = new();
}

public class GattCharacteristicViewModel : INotifyPropertyChanged
{
    private string _parsedValue = "(not read)";
    private string _hexValue = "";
    private string _writeValue = "";
    private string _writeStatus = "";
    private Brush _writeStatusColor = new SolidColorBrush(Color.FromRgb(100, 116, 139));
    private int _writeMode;
    private bool _isNotifying;
    
    public string CharName { get; set; } = "";
    public string CharUuid { get; set; } = "";
    public GattCharacteristic? Characteristic { get; set; }
    
    public bool CanRead { get; set; }
    public bool CanWrite { get; set; }
    public bool CanWriteNoResponse { get; set; }
    public bool CanNotify { get; set; }
    public bool CanIndicate { get; set; }
    
    public bool CanWriteAny => CanWrite || CanWriteNoResponse;
    public bool CanNotifyOrIndicate => CanNotify || CanIndicate;
    
    public Func<byte[], string?>? ParseValueFunc { get; set; }
    
    public string ParsedValue
    {
        get => _parsedValue;
        set { _parsedValue = value; OnPropertyChanged(); }
    }
    
    public string HexValue
    {
        get => _hexValue;
        set { _hexValue = value; OnPropertyChanged(); }
    }
    
    public string WriteValue
    {
        get => _writeValue;
        set { _writeValue = value; OnPropertyChanged(); }
    }
    
    public int WriteMode
    {
        get => _writeMode;
        set { _writeMode = value; OnPropertyChanged(); }
    }
    
    public string WriteStatus
    {
        get => _writeStatus;
        set { _writeStatus = value; OnPropertyChanged(); }
    }
    
    public Brush WriteStatusColor
    {
        get => _writeStatusColor;
        set { _writeStatusColor = value; OnPropertyChanged(); }
    }
    
    public bool IsNotifying
    {
        get => _isNotifying;
        set { _isNotifying = value; OnPropertyChanged(); OnPropertyChanged(nameof(NotifyButtonText)); }
    }
    
    public string NotifyButtonText => IsNotifying ? "Stop Notify" : (CanNotify ? "Notify" : "Indicate");
    
    public ObservableCollection<string> NotificationLog { get; } = new();
    
    public void UpdateValue(byte[] data)
    {
        HexValue = BitConverter.ToString(data).Replace("-", " ");
        ParsedValue = ParseValueFunc?.Invoke(data) ?? HexValue;
    }
    
    public void OnValueChanged(GattCharacteristic sender, GattValueChangedEventArgs args)
    {
        var data = args.CharacteristicValue.ToArray();
        var timestamp = DateTime.Now.ToString("HH:mm:ss.fff");
        var hex = BitConverter.ToString(data).Replace("-", " ");
        var parsed = ParseValueFunc?.Invoke(data);
        
        System.Windows.Application.Current.Dispatcher.BeginInvoke(() =>
        {
            UpdateValue(data);
            
            var logEntry = $"[{timestamp}] {parsed ?? hex}";
            NotificationLog.Add(logEntry);
            
            if (NotificationLog.Count > 50)
            {
                NotificationLog.RemoveAt(0);
            }
        });
    }
    
    public event PropertyChangedEventHandler? PropertyChanged;
    
    protected void OnPropertyChanged([System.Runtime.CompilerServices.CallerMemberName] string? propertyName = null)
    {
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
    }
}
