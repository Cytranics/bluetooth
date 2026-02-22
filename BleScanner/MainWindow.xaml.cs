using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.Advertisement;
using Windows.Devices.Bluetooth.GenericAttributeProfile;
using Windows.Devices.Enumeration;
using System.Runtime.InteropServices.WindowsRuntime;
using BleScanner.RawBle;

namespace BleScanner;

public class BoolToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        return value is bool b && b ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
    {
        return value is Visibility v && v == Visibility.Visible;
    }
}

public class InverseBoolToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        return value is bool b && b ? Visibility.Collapsed : Visibility.Visible;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
    {
        return value is Visibility v && v == Visibility.Collapsed;
    }
}

public class StringToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        return value is string s && !string.IsNullOrEmpty(s) ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
    {
        throw new NotImplementedException();
    }
}

public partial class MainWindow : Window
{
    private BluetoothLEAdvertisementWatcher? _watcher;
    private DeviceWatcher? _classicWatcher;
    private RawBleScanner? _rawScanner;
    private readonly ObservableCollection<BleDevice> _devices = new();
    private readonly Dictionary<ulong, BleDevice> _deviceMap = new();
    private readonly Dictionary<string, BleDevice> _rawDeviceMap = new();
    private readonly Dictionary<string, BleDevice> _classicDeviceMap = new();
    private readonly ConcurrentQueue<BleAdvertisement> _pendingUpdates = new();
    private readonly ConcurrentQueue<BleDevice> _gattQueryQueue = new();
    private volatile bool _isScanning;
    private bool _useRawMode;
    private bool _scanBle = true;
    private bool _scanClassic = true;
    private Thread? _processingThread;
    private Task? _gattQueryTask;
    private CancellationTokenSource? _gattCts;
    private readonly ManualResetEventSlim _stopSignal = new(false);
    private readonly SemaphoreSlim _gattSemaphore = new(2); // Max 2 concurrent GATT connections
    
    private static readonly SolidColorBrush GreenBrush = new(Color.FromRgb(34, 197, 94));
    private static readonly SolidColorBrush GrayBrush = new(Color.FromRgb(100, 116, 139));
    private static readonly SolidColorBrush OrangeBrush = new(Color.FromRgb(249, 115, 22));
    
    static MainWindow()
    {
        GreenBrush.Freeze();
        GrayBrush.Freeze();
        OrangeBrush.Freeze();
    }

    public MainWindow()
    {
        InitializeComponent();
        DeviceListView.ItemsSource = _devices;
        _devices.CollectionChanged += (s, e) => UpdateStatistics();
        
        SetProcessPriority();
        RefreshBluetoothAdapters();
    }
    
    private void RefreshBluetoothAdapters()
    {
        var adapters = BluetoothAdapterEnumerator.GetAdapters();
        AdapterComboBox.Items.Clear();
        
        if (adapters.Count == 0)
        {
            AdapterComboBox.Items.Add(new BluetoothAdapterInfo 
            { 
                Name = "(No adapters found)", 
                DevicePath = "" 
            });
        }
        else
        {
            foreach (var adapter in adapters)
            {
                AdapterComboBox.Items.Add(adapter);
            }
        }
        
        AdapterComboBox.SelectedIndex = 0;
    }
    
    private void ScanMode_Changed(object sender, RoutedEventArgs e)
    {
        if (AdapterSelectionPanel != null)
        {
            AdapterSelectionPanel.Visibility = RawModeRadio.IsChecked == true 
                ? Visibility.Visible 
                : Visibility.Collapsed;
            
            if (RawModeRadio.IsChecked == true && AdapterComboBox.Items.Count <= 1)
            {
                RefreshBluetoothAdapters();
            }
        }
    }
    
    private void RefreshAdaptersButton_Click(object sender, RoutedEventArgs e)
    {
        RefreshBluetoothAdapters();
        
        var count = AdapterComboBox.Items.Count;
        var first = AdapterComboBox.Items.Count > 0 ? AdapterComboBox.Items[0] as BluetoothAdapterInfo : null;
        var hasAdapters = first?.DevicePath != "";
        
        StatusText.Text = hasAdapters 
            ? $"Found {count} Bluetooth adapter(s)" 
            : "No Bluetooth adapters found";
    }
    
    private static void SetProcessPriority()
    {
        try
        {
            System.Diagnostics.Process.GetCurrentProcess().PriorityClass = 
                System.Diagnostics.ProcessPriorityClass.High;
        }
        catch { }
    }
    
    [StructLayout(LayoutKind.Sequential)]
    private struct BleAdvertisement
    {
        public ulong Address;
        public short Rssi;
        public long TimestampTicks;
        public int NameHash;
        public bool HasName;
        public ushort ManufacturerId;
        public int ManufacturerDataHash;
        public bool HasManufacturerData;
        public bool IsConnectable;
    }
    
    private readonly ConcurrentDictionary<int, string> _nameCache = new();
    private readonly ConcurrentDictionary<int, byte[]> _manufacturerDataCache = new();

    private void ScanButton_Click(object sender, RoutedEventArgs e)
    {
        if (_isScanning)
        {
            StopScanning();
        }
        else
        {
            StartScanning();
        }
    }

    private void StartScanning()
    {
        _useRawMode = RawModeRadio.IsChecked == true;
        _scanBle = ScanBleCheckbox.IsChecked == true;
        _scanClassic = ScanClassicCheckbox.IsChecked == true;
        
        if (!_scanBle && !_scanClassic)
        {
            MessageBox.Show("Please select at least one scan type (BLE or Classic).",
                "No Scan Type Selected", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        
        if (_useRawMode)
        {
            StartRawScanning();
        }
        else
        {
            if (_scanBle)
            {
                StartWinRtScanning();
            }
            if (_scanClassic)
            {
                StartClassicScanning();
            }
            
            _isScanning = true;
            ScanButtonText.Text = "Stop Scanning";
            
            var mode = (_scanBle, _scanClassic) switch
            {
                (true, true) => "BLE + Classic",
                (true, false) => "BLE only",
                (false, true) => "Classic only",
                _ => ""
            };
            StatusText.Text = $"Scanning ({mode})...";
            StatusIndicator.Fill = GreenBrush;
            
            WinRtModeRadio.IsEnabled = false;
            RawModeRadio.IsEnabled = false;
            ScanBleCheckbox.IsEnabled = false;
            ScanClassicCheckbox.IsEnabled = false;
            EmptyState.Visibility = Visibility.Collapsed;
        }
    }
    
    private void StartWinRtScanning()
    {
        try
        {
            _watcher = new BluetoothLEAdvertisementWatcher
            {
                ScanningMode = BluetoothLEScanningMode.Active,
                AllowExtendedAdvertisements = true
            };
            
            _watcher.SignalStrengthFilter.SamplingInterval = TimeSpan.Zero;
            _watcher.SignalStrengthFilter.OutOfRangeTimeout = TimeSpan.FromMilliseconds(500);
            _watcher.SignalStrengthFilter.InRangeThresholdInDBm = -127;
            _watcher.SignalStrengthFilter.OutOfRangeThresholdInDBm = -127;

            _watcher.Received += Watcher_Received;
            _watcher.Stopped += Watcher_Stopped;
            
            _stopSignal.Reset();
            _processingThread = new Thread(ProcessingLoop)
            {
                IsBackground = true,
                Priority = ThreadPriority.Highest,
                Name = "BLE Processing"
            };
            _processingThread.Start();

            _watcher.Start();
            
            // Start background GATT query task
            _gattCts = new CancellationTokenSource();
            _gattQueryTask = Task.Run(() => GattQueryLoopAsync(_gattCts.Token));
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Failed to start BLE scanning: {ex.Message}\n\nMake sure Bluetooth is enabled.", 
                "Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }
    
    private void StartClassicScanning()
    {
        try
        {
            // Use minimal property set that is known to work
            string[] requestedProperties = {
                "System.Devices.Aep.DeviceAddress",
                "System.Devices.Aep.IsConnected"
            };
            
            // Create watcher for Classic Bluetooth devices (both paired and unpaired)
            // Use the generic Bluetooth selector
            string selector = "System.Devices.Aep.ProtocolId:=\"{E0CBF06C-CD8B-4647-BB8A-263B43F0F974}\"";
            
            _classicWatcher = DeviceInformation.CreateWatcher(
                selector,
                requestedProperties,
                DeviceInformationKind.AssociationEndpoint);
            
            _classicWatcher.Added += ClassicWatcher_Added;
            _classicWatcher.Updated += ClassicWatcher_Updated;
            _classicWatcher.Removed += ClassicWatcher_Removed;
            _classicWatcher.EnumerationCompleted += ClassicWatcher_EnumerationCompleted;
            _classicWatcher.Stopped += ClassicWatcher_Stopped;
            
            _classicWatcher.Start();
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Failed to start Classic Bluetooth scanning: {ex.Message}", 
                "Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }
    
    private void ClassicWatcher_Added(DeviceWatcher sender, DeviceInformation deviceInfo)
    {
        Dispatcher.BeginInvoke(() => ProcessClassicDevice(deviceInfo, isNew: true));
    }
    
    private void ClassicWatcher_Updated(DeviceWatcher sender, DeviceInformationUpdate deviceUpdate)
    {
        Dispatcher.BeginInvoke(() =>
        {
            if (_classicDeviceMap.TryGetValue(deviceUpdate.Id, out var device))
            {
                device.LastSeen = DateTime.Now;
                
                if (deviceUpdate.Properties.TryGetValue("System.Devices.Aep.SignalStrength", out var rssiObj) && rssiObj is int rssi)
                {
                    device.Rssi = (short)rssi;
                }
            }
        });
    }
    
    private void ClassicWatcher_Removed(DeviceWatcher sender, DeviceInformationUpdate deviceUpdate)
    {
        // Device removed - could mark as stale or remove
    }
    
    private void ClassicWatcher_EnumerationCompleted(DeviceWatcher sender, object args)
    {
        // Initial enumeration complete, watcher continues monitoring
    }
    
    private void ClassicWatcher_Stopped(DeviceWatcher sender, object args)
    {
        // Watcher stopped
    }
    
    private void ProcessClassicDevice(DeviceInformation deviceInfo, bool isNew)
    {
        var deviceId = deviceInfo.Id;
        
        if (_classicDeviceMap.TryGetValue(deviceId, out var existingDevice))
        {
            existingDevice.LastSeen = DateTime.Now;
            
            if (deviceInfo.Properties.TryGetValue("System.Devices.Aep.SignalStrength", out var rssiObj) && rssiObj is int rssi)
            {
                existingDevice.Rssi = (short)rssi;
            }
            return;
        }
        
        // Extract device address
        string address = "Unknown";
        if (deviceInfo.Properties.TryGetValue("System.Devices.Aep.DeviceAddress", out var addrObj) && addrObj is string addrStr)
        {
            address = FormatClassicAddress(addrStr);
        }
        
        // Check if this device already exists as a BLE device (dual-mode)
        ulong rawAddress = ParseClassicAddress(address);
        if (_deviceMap.TryGetValue(rawAddress, out var bleDevice))
        {
            // Upgrade to dual-mode
            bleDevice.BluetoothType = BluetoothType.DualMode;
            bleDevice.IsPaired = deviceInfo.Pairing?.IsPaired ?? false;
            UpdateClassicDeviceClass(bleDevice, deviceInfo);
            _classicDeviceMap[deviceId] = bleDevice;
            return;
        }
        
        // Create new Classic device
        var name = string.IsNullOrEmpty(deviceInfo.Name) ? "Unknown Device" : deviceInfo.Name;
        
        short signalStrength = -80; // Default signal strength for Classic
        if (deviceInfo.Properties.TryGetValue("System.Devices.Aep.SignalStrength", out var sigObj) && sigObj is int sig)
        {
            signalStrength = (short)sig;
        }
        
        var device = new BleDevice
        {
            Name = name,
            Address = address,
            RawAddress = rawAddress,
            Rssi = signalStrength,
            LastSeen = DateTime.Now,
            BluetoothType = BluetoothType.Classic,
            IsPaired = deviceInfo.Pairing?.IsPaired ?? false,
            IsConnectable = true
        };
        
        UpdateClassicDeviceClass(device, deviceInfo);
        
        _classicDeviceMap[deviceId] = device;
        _deviceMap[rawAddress] = device;
        _devices.Add(device);
    }
    
    private void UpdateClassicDeviceClass(BleDevice device, DeviceInformation deviceInfo)
    {
        // Try to get device class info asynchronously
        _ = Task.Run(async () =>
        {
            try
            {
                var btDevice = await BluetoothDevice.FromIdAsync(deviceInfo.Id);
                if (btDevice != null)
                {
                    var classOfDevice = btDevice.ClassOfDevice;
                    string deviceClass = GetClassicDeviceClassName((uint)classOfDevice.MajorClass);
                    
                    if (!string.IsNullOrEmpty(deviceClass))
                    {
                        Dispatcher.Invoke(() =>
                        {
                            device.ClassicDeviceClass = deviceClass;
                            device.DeviceType = deviceClass;
                        });
                    }
                    
                    // Also update the name if we got a better one
                    if (!string.IsNullOrEmpty(btDevice.Name) && device.Name == "Unknown Device")
                    {
                        Dispatcher.Invoke(() => device.Name = btDevice.Name);
                    }
                }
            }
            catch { }
        });
    }
    
    private static string GetClassicDeviceClassName(uint majorClass)
    {
        return majorClass switch
        {
            0x01 => "Computer",
            0x02 => "Phone",
            0x03 => "Network",
            0x04 => "Audio/Video",
            0x05 => "Peripheral",
            0x06 => "Imaging",
            0x07 => "Wearable",
            0x08 => "Toy",
            0x09 => "Health",
            0x1F => "Uncategorized",
            _ => ""
        };
    }
    
    private static string FormatClassicAddress(string address)
    {
        // Classic addresses may come as "XX:XX:XX:XX:XX:XX" or raw hex
        if (address.Contains(':'))
            return address.ToUpperInvariant();
            
        if (address.Length == 12)
        {
            return $"{address[0..2]}:{address[2..4]}:{address[4..6]}:{address[6..8]}:{address[8..10]}:{address[10..12]}".ToUpperInvariant();
        }
        
        return address;
    }
    
    private static ulong ParseClassicAddress(string address)
    {
        try
        {
            var clean = address.Replace(":", "").Replace("-", "");
            return Convert.ToUInt64(clean, 16);
        }
        catch
        {
            return 0;
        }
    }
    
    private void StartRawScanning()
    {
        try
        {
            var selectedAdapter = AdapterComboBox.SelectedItem as BluetoothAdapterInfo;
            var devicePath = selectedAdapter?.DevicePath;
            
            if (string.IsNullOrEmpty(devicePath) || devicePath.StartsWith("("))
            {
                MessageBox.Show(
                    "Please select a valid Bluetooth adapter.\n\n" +
                    "Click 'Refresh' to scan for available adapters.",
                    "No Adapter Selected", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
            
            _rawScanner = new RawBleScanner();
            
            _rawScanner.OnDeviceDiscovered += device => Dispatcher.BeginInvoke(() => OnRawDeviceDiscovered(device));
            _rawScanner.OnDeviceUpdated += device => Dispatcher.BeginInvoke(() => OnRawDeviceUpdated(device));
            _rawScanner.OnError += error => Dispatcher.BeginInvoke(() => 
            {
                StatusText.Text = $"Error: {error}";
            });
            _rawScanner.OnLog += log => Dispatcher.BeginInvoke(() =>
            {
                StatusText.Text = log;
            });
            
            if (!_rawScanner.Start(devicePath))
            {
                MessageBox.Show(
                    $"Failed to open adapter: {selectedAdapter?.Name}\n\n" +
                    "This mode requires:\n" +
                    "• Administrator privileges\n" +
                    "• A compatible Bluetooth adapter\n" +
                    "• The adapter to not be exclusively locked by Windows\n\n" +
                    "Try:\n" +
                    "1. Run as Administrator\n" +
                    "2. Select a different adapter (USB dongle recommended)\n" +
                    "3. Use WinRT mode instead",
                    "Raw Mode Error", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
            
            _isScanning = true;
            ScanButtonText.Text = "Stop Scanning";
            StatusText.Text = $"Raw HCI: {selectedAdapter?.Name}";
            StatusIndicator.Fill = OrangeBrush;
            
            WinRtModeRadio.IsEnabled = false;
            RawModeRadio.IsEnabled = false;
            AdapterComboBox.IsEnabled = false;
            RefreshAdaptersButton.IsEnabled = false;
            EmptyState.Visibility = Visibility.Collapsed;
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Failed to start raw scanning: {ex.Message}", 
                "Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }
    
    private void OnRawDeviceDiscovered(RawBleDevice rawDevice)
    {
        var device = new BleDevice
        {
            Name = rawDevice.Name,
            Address = rawDevice.Address,
            RawAddress = ParseMacAddress(rawDevice.Address),
            LastSeen = rawDevice.LastSeen.ToLocalTime()
        };
        device.UpdateFast((short)rawDevice.Rssi, DateTime.Now);
        
        _rawDeviceMap[rawDevice.Address] = device;
        _devices.Add(device);
        
        if (EmptyState.Visibility == Visibility.Visible)
        {
            EmptyState.Visibility = Visibility.Collapsed;
        }
        
        UpdateStatistics();
    }
    
    private void OnRawDeviceUpdated(RawBleDevice rawDevice)
    {
        if (_rawDeviceMap.TryGetValue(rawDevice.Address, out var device))
        {
            device.UpdateFast((short)rawDevice.Rssi, DateTime.Now);
            
            if (rawDevice.Name != "Unknown" && device.Name == "Unknown Device")
            {
                device.Name = rawDevice.Name;
            }
        }
        
        UpdateStatistics();
    }
    
    private static ulong ParseMacAddress(string address)
    {
        var parts = address.Split(':');
        if (parts.Length != 6) return 0;
        
        ulong result = 0;
        for (int i = 0; i < 6; i++)
        {
            result |= (ulong)Convert.ToByte(parts[i], 16) << ((5 - i) * 8);
        }
        return result;
    }

    private void StopScanning()
    {
        _isScanning = false;
        _stopSignal.Set();
        
        // Cancel GATT query task
        _gattCts?.Cancel();
        
        if (_watcher != null)
        {
            _watcher.Stop();
            _watcher.Received -= Watcher_Received;
            _watcher.Stopped -= Watcher_Stopped;
            _watcher = null;
        }
        
        if (_classicWatcher != null)
        {
            _classicWatcher.Stop();
            _classicWatcher.Added -= ClassicWatcher_Added;
            _classicWatcher.Updated -= ClassicWatcher_Updated;
            _classicWatcher.Removed -= ClassicWatcher_Removed;
            _classicWatcher.EnumerationCompleted -= ClassicWatcher_EnumerationCompleted;
            _classicWatcher.Stopped -= ClassicWatcher_Stopped;
            _classicWatcher = null;
        }
        
        if (_rawScanner != null)
        {
            _rawScanner.Stop();
            _rawScanner.Dispose();
            _rawScanner = null;
        }
        
        _processingThread?.Join(100);
        _processingThread = null;
        
        // Wait for GATT task to finish
        try { _gattQueryTask?.Wait(500); } catch { }
        _gattCts?.Dispose();
        _gattCts = null;

        ScanButtonText.Text = "Start Scanning";
        StatusText.Text = "Scanning stopped";
        StatusIndicator.Fill = GrayBrush;
        
        WinRtModeRadio.IsEnabled = true;
        RawModeRadio.IsEnabled = true;
        ScanBleCheckbox.IsEnabled = true;
        ScanClassicCheckbox.IsEnabled = true;
        AdapterComboBox.IsEnabled = true;
        RefreshAdaptersButton.IsEnabled = true;
    }
    
    private async Task GattQueryLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            if (_gattQueryQueue.TryDequeue(out var device))
            {
                await _gattSemaphore.WaitAsync(ct);
                try
                {
                    await QueryDeviceGattAsync(device, ct);
                }
                finally
                {
                    _gattSemaphore.Release();
                }
            }
            else
            {
                await Task.Delay(100, ct);
            }
        }
    }
    
    private async Task QueryDeviceGattAsync(BleDevice device, CancellationToken ct)
    {
        BluetoothLEDevice? bleDevice = null;
        
        try
        {
            Dispatcher.Invoke(() => device.ConnectionState = GattConnectionState.Connecting);
            
            bleDevice = await BluetoothLEDevice.FromBluetoothAddressAsync(device.RawAddress);
            
            if (bleDevice == null)
            {
                Dispatcher.Invoke(() => device.ConnectionState = GattConnectionState.Failed);
                return;
            }
            
            Dispatcher.Invoke(() => device.ConnectionState = GattConnectionState.Connected);
            
            var servicesResult = await bleDevice.GetGattServicesAsync(BluetoothCacheMode.Uncached);
            
            if (servicesResult.Status != GattCommunicationStatus.Success)
            {
                Dispatcher.Invoke(() => device.ConnectionState = GattConnectionState.Failed);
                return;
            }
            
            var serviceNames = new List<string>();
            string? deviceName = null;
            string? manufacturer = null;
            string? model = null;
            int? batteryLevel = null;
            
            foreach (var service in servicesResult.Services)
            {
                if (ct.IsCancellationRequested) break;
                
                var serviceName = GetGattServiceName(service.Uuid);
                if (!serviceName.StartsWith("0x") && !serviceName.StartsWith("Unknown"))
                {
                    serviceNames.Add(serviceName);
                }
                
                try
                {
                    var charsResult = await service.GetCharacteristicsAsync(BluetoothCacheMode.Uncached);
                    
                    if (charsResult.Status == GattCommunicationStatus.Success)
                    {
                        foreach (var characteristic in charsResult.Characteristics)
                        {
                            if (ct.IsCancellationRequested) break;
                            
                            if (characteristic.CharacteristicProperties.HasFlag(GattCharacteristicProperties.Read))
                            {
                                try
                                {
                                    var readResult = await characteristic.ReadValueAsync(BluetoothCacheMode.Uncached);
                                    if (readResult.Status == GattCommunicationStatus.Success)
                                    {
                                        var data = readResult.Value.ToArray();
                                        var uuidStr = characteristic.Uuid.ToString().ToUpperInvariant();
                                        
                                        switch (uuidStr)
                                        {
                                            case "00002A00-0000-1000-8000-00805F9B34FB": // Device Name
                                                deviceName = System.Text.Encoding.UTF8.GetString(data).TrimEnd('\0');
                                                break;
                                            case "00002A29-0000-1000-8000-00805F9B34FB": // Manufacturer
                                                manufacturer = System.Text.Encoding.UTF8.GetString(data).TrimEnd('\0');
                                                break;
                                            case "00002A24-0000-1000-8000-00805F9B34FB": // Model
                                                model = System.Text.Encoding.UTF8.GetString(data).TrimEnd('\0');
                                                break;
                                            case "00002A19-0000-1000-8000-00805F9B34FB": // Battery Level
                                                if (data.Length > 0) batteryLevel = data[0];
                                                break;
                                        }
                                    }
                                }
                                catch { }
                            }
                        }
                    }
                }
                catch { }
            }
            
            Dispatcher.Invoke(() =>
            {
                device.Services = serviceNames;
                device.GattQuerySucceeded = true;
                device.ConnectionState = GattConnectionState.Completed;
                
                if (!string.IsNullOrEmpty(deviceName) && device.Name == "Unknown Device")
                {
                    device.Name = deviceName;
                }
                
                if (!string.IsNullOrEmpty(manufacturer))
                {
                    device.Manufacturer = manufacturer;
                }
                
                if (!string.IsNullOrEmpty(model))
                {
                    device.Model = model;
                }
                
                if (batteryLevel.HasValue)
                {
                    device.BatteryLevel = batteryLevel;
                }
                
                // Build GATT info summary
                var infoParts = new List<string>();
                if (!string.IsNullOrEmpty(manufacturer)) infoParts.Add(manufacturer);
                if (!string.IsNullOrEmpty(model)) infoParts.Add(model);
                if (batteryLevel.HasValue) infoParts.Add($"Battery: {batteryLevel}%");
                
                if (infoParts.Count > 0)
                {
                    device.GattInfo = string.Join(" | ", infoParts);
                }
            });
        }
        catch
        {
            Dispatcher.Invoke(() => device.ConnectionState = GattConnectionState.Failed);
        }
        finally
        {
            bleDevice?.Dispose();
        }
    }
    
    private static string GetGattServiceName(Guid uuid)
    {
        var uuidStr = uuid.ToString().ToUpperInvariant();
        var shortUuid = uuidStr.Substring(4, 4);
        
        return shortUuid switch
        {
            "1800" => "Generic Access",
            "1801" => "Generic Attribute",
            "180A" => "Device Info",
            "180F" => "Battery",
            "1805" => "Current Time",
            "1802" => "Immediate Alert",
            "1803" => "Link Loss",
            "1804" => "Tx Power",
            "180D" => "Heart Rate",
            "1812" => "HID",
            "1813" => "Scan Parameters",
            "181C" => "User Data",
            "FE2C" => "Apple Continuity",
            "D0611E78" => "Apple Nearby",
            _ when uuidStr.Contains("D0611E78") => "Apple Nearby",
            _ when uuidStr.Contains("9FA480E0") => "Apple Media",
            _ when uuidStr.Contains("89D3502B") => "Apple Notification",
            _ => $"0x{shortUuid}"
        };
    }

    private void Watcher_Received(BluetoothLEAdvertisementWatcher sender, BluetoothLEAdvertisementReceivedEventArgs args)
    {
        var name = args.Advertisement.LocalName;
        var hasName = !string.IsNullOrEmpty(name);
        var nameHash = 0;
        
        if (hasName)
        {
            nameHash = name.GetHashCode();
            _nameCache.TryAdd(nameHash, name);
        }
        
        ushort manufacturerId = 0;
        int manufacturerDataHash = 0;
        bool hasManufacturerData = false;
        
        var manufacturerDataSections = args.Advertisement.ManufacturerData;
        if (manufacturerDataSections.Count > 0)
        {
            var mfgData = manufacturerDataSections[0];
            manufacturerId = mfgData.CompanyId;
            
            using var reader = Windows.Storage.Streams.DataReader.FromBuffer(mfgData.Data);
            var dataBytes = new byte[mfgData.Data.Length];
            reader.ReadBytes(dataBytes);
            
            manufacturerDataHash = ComputeDataHash(manufacturerId, dataBytes);
            _manufacturerDataCache.TryAdd(manufacturerDataHash, dataBytes);
            hasManufacturerData = true;
        }
        
        var isConnectable = args.AdvertisementType == BluetoothLEAdvertisementType.ConnectableUndirected ||
                            args.AdvertisementType == BluetoothLEAdvertisementType.ConnectableDirected;
        
        _pendingUpdates.Enqueue(new BleAdvertisement
        {
            Address = args.BluetoothAddress,
            Rssi = args.RawSignalStrengthInDBm,
            TimestampTicks = DateTime.UtcNow.Ticks,
            NameHash = nameHash,
            HasName = hasName,
            ManufacturerId = manufacturerId,
            ManufacturerDataHash = manufacturerDataHash,
            HasManufacturerData = hasManufacturerData,
            IsConnectable = isConnectable
        });
    }
    
    private static int ComputeDataHash(ushort companyId, byte[] data)
    {
        unchecked
        {
            int hash = companyId;
            foreach (var b in data)
                hash = (hash * 31) ^ b;
            return hash;
        }
    }
    
    private void ProcessingLoop()
    {
        var localBatch = new List<BleAdvertisement>(256);
        var spinWait = new SpinWait();
        
        while (!_stopSignal.IsSet)
        {
            localBatch.Clear();
            
            while (localBatch.Count < 256 && _pendingUpdates.TryDequeue(out var adv))
            {
                localBatch.Add(adv);
            }
            
            if (localBatch.Count > 0)
            {
                var batch = localBatch.ToArray();
                Dispatcher.BeginInvoke(DispatcherPriority.Send, () => ProcessBatch(batch));
            }
            else
            {
                spinWait.SpinOnce();
                if (spinWait.NextSpinWillYield)
                {
                    Thread.Sleep(1);
                    spinWait.Reset();
                }
            }
        }
    }
    
    private void ProcessBatch(BleAdvertisement[] batch)
    {
        var now = DateTime.Now;
        
        foreach (ref readonly var adv in batch.AsSpan())
        {
            string name = adv.HasName && _nameCache.TryGetValue(adv.NameHash, out var cached) 
                ? cached 
                : "Unknown Device";
            
            byte[]? mfgData = null;
            if (adv.HasManufacturerData)
            {
                _manufacturerDataCache.TryGetValue(adv.ManufacturerDataHash, out mfgData);
            }
            
            bool isApple = adv.ManufacturerId == AppleContinuity.AppleDecoder.AppleCompanyId;
            AppleContinuity.AppleContinuityData? appleData = null;
            string appleInfo = "";
            
            if (isApple && mfgData != null)
            {
                appleData = AppleContinuity.AppleDecoder.Decode(mfgData);
                appleInfo = appleData?.GetSummary() ?? "";
            }
            
            if (_deviceMap.TryGetValue(adv.Address, out var existingDevice))
            {
                existingDevice.UpdateFast(adv.Rssi, now);
                if (adv.HasName && existingDevice.Name == "Unknown Device")
                {
                    existingDevice.Name = name;
                }
                
                if (isApple)
                {
                    existingDevice.IsAppleDevice = true;
                    existingDevice.ManufacturerId = adv.ManufacturerId;
                    existingDevice.ManufacturerData = mfgData;
                    existingDevice.AppleData = appleData;
                    if (!string.IsNullOrEmpty(appleInfo))
                    {
                        existingDevice.AppleInfo = appleInfo;
                    }
                }
            }
            else
            {
                var device = new BleDevice
                {
                    Name = name,
                    Address = FormatBluetoothAddressFast(adv.Address),
                    RawAddress = adv.Address,
                    LastSeen = now,
                    IsAppleDevice = isApple,
                    ManufacturerId = isApple ? adv.ManufacturerId : null,
                    ManufacturerData = mfgData,
                    AppleData = appleData,
                    AppleInfo = appleInfo,
                    IsConnectable = adv.IsConnectable
                };
                device.UpdateFast(adv.Rssi, now);

                _deviceMap[adv.Address] = device;
                _devices.Add(device);
                
                // Queue for background GATT query if connectable and strong enough signal
                if (adv.IsConnectable && adv.Rssi > -80 && !device.GattQueryAttempted)
                {
                    device.GattQueryAttempted = true;
                    device.ConnectionState = GattConnectionState.Queued;
                    _gattQueryQueue.Enqueue(device);
                }
                
                if (EmptyState.Visibility == Visibility.Visible)
                {
                    EmptyState.Visibility = Visibility.Collapsed;
                }
            }
        }
        
        UpdateStatistics();
    }

    private void Watcher_Stopped(BluetoothLEAdvertisementWatcher sender, BluetoothLEAdvertisementWatcherStoppedEventArgs args)
    {
        Dispatcher.BeginInvoke(() =>
        {
            _isScanning = false;
            ScanButtonText.Text = "Start Scanning";
            StatusIndicator.Fill = GrayBrush;
            
            if (args.Error == BluetoothError.RadioNotAvailable)
            {
                StatusText.Text = "Bluetooth unavailable";
                MessageBox.Show("Bluetooth radio is not available. Please enable Bluetooth.", 
                    "Bluetooth Unavailable", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
            else if (args.Error == BluetoothError.Success)
            {
                StatusText.Text = "Scanning stopped";
            }
            else
            {
                StatusText.Text = $"Error: {args.Error}";
            }
        });
    }

    private void ClearButton_Click(object sender, RoutedEventArgs e)
    {
        _devices.Clear();
        _deviceMap.Clear();
        _rawDeviceMap.Clear();
        _classicDeviceMap.Clear();
        _nameCache.Clear();
        _rawScanner?.Clear();
        while (_pendingUpdates.TryDequeue(out _)) { }
        UpdateStatistics();
        EmptyState.Visibility = Visibility.Visible;
    }

    private void ExportButton_Click(object sender, RoutedEventArgs e)
    {
        if (_devices.Count == 0)
        {
            MessageBox.Show("No devices to export. Start scanning to discover devices first.", 
                "No Data", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        var saveDialog = new SaveFileDialog
        {
            Filter = "CSV Files (*.csv)|*.csv|Text Files (*.txt)|*.txt",
            DefaultExt = "csv",
            FileName = $"BLE_Devices_{DateTime.Now:yyyy-MM-dd_HHmmss}"
        };

        if (saveDialog.ShowDialog() == true)
        {
            try
            {
                using var writer = new StreamWriter(saveDialog.FileName);
                writer.WriteLine("Name,Address,RSSI (dBm),Last Seen");
                
                foreach (var device in _devices)
                {
                    var name = device.Name.Replace(",", ";");
                    writer.WriteLine($"\"{name}\",{device.Address},{device.Rssi},{device.LastSeen:yyyy-MM-dd HH:mm:ss.fff}");
                }

                MessageBox.Show($"Successfully exported {_devices.Count} devices to:\n{saveDialog.FileName}", 
                    "Export Complete", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Failed to export: {ex.Message}", 
                    "Export Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
    }

    private void UpdateStatistics()
    {
        var visibleDevices = _devices.Where(d => !_appleFilterEnabled || d.IsAppleDevice).ToList();
        
        TotalDevicesCount.Text = _appleFilterEnabled 
            ? $"{visibleDevices.Count}" 
            : _devices.Count.ToString();
        
        int strongCount = 0, namedCount = 0;
        foreach (var d in visibleDevices)
        {
            if (d.Rssi > -50) strongCount++;
            if (d.Name != "Unknown Device") namedCount++;
        }
        
        StrongSignalCount.Text = strongCount.ToString();
        NamedDevicesCount.Text = _appleFilterEnabled 
            ? visibleDevices.Count(d => d.IsAppleDevice).ToString()
            : namedCount.ToString();
    }
    
    private bool _appleFilterEnabled;
    
    private void AppleFilter_Changed(object sender, RoutedEventArgs e)
    {
        _appleFilterEnabled = AppleOnlyCheckbox.IsChecked == true;
        ApplyDeviceFilter();
        UpdateStatistics();
    }
    
    private void ApplyDeviceFilter()
    {
        if (DeviceListView.ItemsSource is not System.Collections.ObjectModel.ObservableCollection<BleDevice>)
            return;
            
        var view = System.Windows.Data.CollectionViewSource.GetDefaultView(_devices);
        if (_appleFilterEnabled)
        {
            view.Filter = obj => obj is BleDevice device && device.IsAppleDevice;
        }
        else
        {
            view.Filter = null;
        }
    }
    
    private void DeviceListView_MouseDoubleClick(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        if (DeviceListView.SelectedItem is BleDevice device)
        {
            var detailWindow = new DeviceDetailWindow(device.RawAddress, device.Name, device.Address)
            {
                Owner = this
            };
            
            // Wire up pause/resume for better GATT performance during connection
            detailWindow.OnConnectionStateChanged = (isConnected) =>
            {
                if (isConnected)
                {
                    PauseScanningForConnection();
                }
                else
                {
                    ResumeScanningAfterConnection();
                }
            };
            
            detailWindow.Show();
        }
    }
    
    private bool _wasScanningBeforePause;
    private bool _isPausedForConnection;
    
    private void PauseScanningForConnection()
    {
        if (_isPausedForConnection) return;
        
        _wasScanningBeforePause = _isScanning;
        if (_isScanning)
        {
            // Pause the watcher but keep state
            _isPausedForConnection = true;
            _watcher?.Stop();
            
            Dispatcher.BeginInvoke(() =>
            {
                StatusText.Text = "Paused (GATT connection active)";
            });
        }
    }
    
    private void ResumeScanningAfterConnection()
    {
        if (!_isPausedForConnection) return;
        
        _isPausedForConnection = false;
        if (_wasScanningBeforePause)
        {
            _watcher?.Start();
            
            Dispatcher.BeginInvoke(() =>
            {
                StatusText.Text = "Scanning...";
            });
        }
    }

    private static readonly char[] HexChars = "0123456789ABCDEF".ToCharArray();
    
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static string FormatBluetoothAddressFast(ulong address)
    {
        Span<char> result = stackalloc char[17];
        
        for (int i = 5; i >= 0; i--)
        {
            byte b = (byte)(address >> (i * 8));
            int pos = (5 - i) * 3;
            result[pos] = HexChars[b >> 4];
            result[pos + 1] = HexChars[b & 0xF];
            if (i > 0) result[pos + 2] = ':';
        }
        
        return new string(result);
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        StopScanning();
        _stopSignal.Dispose();
        base.OnClosing(e);
    }
}

public enum BluetoothType
{
    BLE,
    Classic,
    DualMode
}

public class BleDevice : INotifyPropertyChanged
{
    private string _name = string.Empty;
    private string _address = string.Empty;
    private short _rssi;
    private DateTime _lastSeen;
    private SolidColorBrush? _cachedSignalColor;
    private short _lastColorRssi = short.MinValue;
    private string _appleInfo = string.Empty;
    private bool _isAppleDevice;
    private string _gattInfo = string.Empty;
    private string _deviceType = string.Empty;
    private string _manufacturer = string.Empty;
    private string _model = string.Empty;
    private int? _batteryLevel;
    private bool? _isConnectable;
    private GattConnectionState _connectionState = GattConnectionState.Unknown;
    private List<string> _services = new();
    private BluetoothType _bluetoothType = BluetoothType.BLE;
    private string _classicDeviceClass = string.Empty;
    private bool _isPaired;
    
    public ulong RawAddress { get; set; }
    public ushort? ManufacturerId { get; set; }
    public byte[]? ManufacturerData { get; set; }
    public bool GattQueryAttempted { get; set; }
    public bool GattQuerySucceeded { get; set; }
    
    public BluetoothType BluetoothType
    {
        get => _bluetoothType;
        set { _bluetoothType = value; OnPropertyChanged(); OnPropertyChanged(nameof(BluetoothTypeText)); OnPropertyChanged(nameof(BluetoothTypeColor)); }
    }
    
    public string BluetoothTypeText => _bluetoothType switch
    {
        BluetoothType.BLE => "BLE",
        BluetoothType.Classic => "Classic",
        BluetoothType.DualMode => "Dual",
        _ => ""
    };
    
    public Brush BluetoothTypeColor => _bluetoothType switch
    {
        BluetoothType.BLE => new SolidColorBrush(Color.FromRgb(59, 130, 246)),
        BluetoothType.Classic => new SolidColorBrush(Color.FromRgb(168, 85, 247)),
        BluetoothType.DualMode => new SolidColorBrush(Color.FromRgb(34, 197, 94)),
        _ => new SolidColorBrush(Color.FromRgb(100, 116, 139))
    };
    
    public string ClassicDeviceClass
    {
        get => _classicDeviceClass;
        set { _classicDeviceClass = value; OnPropertyChanged(); }
    }
    
    public bool IsPaired
    {
        get => _isPaired;
        set { _isPaired = value; OnPropertyChanged(); OnPropertyChanged(nameof(PairedText)); }
    }
    
    public string PairedText => _isPaired ? "Paired" : "";
    
    public bool IsAppleDevice
    {
        get => _isAppleDevice;
        set { _isAppleDevice = value; OnPropertyChanged(); }
    }
    
    public string AppleInfo
    {
        get => _appleInfo;
        set { _appleInfo = value; OnPropertyChanged(); }
    }
    
    public AppleContinuity.AppleContinuityData? AppleData { get; set; }
    
    public string GattInfo
    {
        get => _gattInfo;
        set { _gattInfo = value; OnPropertyChanged(); }
    }
    
    public string DeviceType
    {
        get => _deviceType;
        set { _deviceType = value; OnPropertyChanged(); }
    }
    
    public string Manufacturer
    {
        get => _manufacturer;
        set { _manufacturer = value; OnPropertyChanged(); }
    }
    
    public string Model
    {
        get => _model;
        set { _model = value; OnPropertyChanged(); }
    }
    
    public int? BatteryLevel
    {
        get => _batteryLevel;
        set { _batteryLevel = value; OnPropertyChanged(); OnPropertyChanged(nameof(BatteryText)); OnPropertyChanged(nameof(HasBattery)); }
    }
    
    public string BatteryText => _batteryLevel.HasValue ? $"{_batteryLevel}%" : "";
    public bool HasBattery => _batteryLevel.HasValue;
    
    public bool? IsConnectable
    {
        get => _isConnectable;
        set { _isConnectable = value; OnPropertyChanged(); OnPropertyChanged(nameof(ConnectableStatus)); }
    }
    
    public string ConnectableStatus => _isConnectable switch
    {
        true => "Connectable",
        false => "Non-Connectable",
        null => ""
    };
    
    public GattConnectionState ConnectionState
    {
        get => _connectionState;
        set { _connectionState = value; OnPropertyChanged(); OnPropertyChanged(nameof(ConnectionStateText)); }
    }
    
    public string ConnectionStateText => _connectionState switch
    {
        GattConnectionState.Unknown => "",
        GattConnectionState.Queued => "Queued...",
        GattConnectionState.Connecting => "Connecting...",
        GattConnectionState.Connected => "Reading...",
        GattConnectionState.Completed => "",
        GattConnectionState.Failed => "Failed",
        GattConnectionState.NotSupported => "No GATT",
        _ => ""
    };
    
    public List<string> Services
    {
        get => _services;
        set { _services = value; OnPropertyChanged(); OnPropertyChanged(nameof(ServicesText)); OnPropertyChanged(nameof(HasServices)); }
    }
    
    public string ServicesText => _services.Count > 0 ? string.Join(" | ", _services.Take(4)) + (_services.Count > 4 ? $" +{_services.Count - 4}" : "") : "";
    public bool HasServices => _services.Count > 0;
    
    private static readonly SolidColorBrush ExcellentBrush;
    private static readonly SolidColorBrush GoodBrush;
    private static readonly SolidColorBrush FairBrush;
    private static readonly SolidColorBrush WeakBrush;
    
    static BleDevice()
    {
        ExcellentBrush = new SolidColorBrush(Color.FromRgb(34, 197, 94));
        GoodBrush = new SolidColorBrush(Color.FromRgb(245, 158, 11));
        FairBrush = new SolidColorBrush(Color.FromRgb(249, 115, 22));
        WeakBrush = new SolidColorBrush(Color.FromRgb(239, 68, 68));
        
        ExcellentBrush.Freeze();
        GoodBrush.Freeze();
        FairBrush.Freeze();
        WeakBrush.Freeze();
    }

    public string Name
    {
        get => _name;
        set { _name = value; OnPropertyChanged(); }
    }

    public string Address
    {
        get => _address;
        set { _address = value; OnPropertyChanged(); }
    }

    public short Rssi
    {
        get => _rssi;
        set 
        { 
            _rssi = value; 
            OnPropertyChanged();
            
            var newColorCategory = GetColorCategory(value);
            var oldColorCategory = GetColorCategory(_lastColorRssi);
            
            if (newColorCategory != oldColorCategory || _cachedSignalColor == null)
            {
                _lastColorRssi = value;
                _cachedSignalColor = GetBrushForCategory(newColorCategory);
                OnPropertyChanged(nameof(SignalColor));
            }
        }
    }
    
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void UpdateFast(short rssi, DateTime time)
    {
        _lastSeen = time;
        
        if (_rssi != rssi)
        {
            Rssi = rssi;
        }
        
        OnPropertyChanged(nameof(LastSeen));
    }
    
    private static int GetColorCategory(short rssi) => rssi switch
    {
        > -50 => 0,
        > -70 => 1,
        > -85 => 2,
        _ => 3
    };
    
    private static SolidColorBrush GetBrushForCategory(int category) => category switch
    {
        0 => ExcellentBrush,
        1 => GoodBrush,
        2 => FairBrush,
        _ => WeakBrush
    };

    public DateTime LastSeen
    {
        get => _lastSeen;
        set { _lastSeen = value; OnPropertyChanged(); }
    }

    public Brush SignalColor => _cachedSignalColor ?? WeakBrush;

    public event PropertyChangedEventHandler? PropertyChanged;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    protected void OnPropertyChanged([CallerMemberName] string? propertyName = null)
    {
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
    }
}

public enum GattConnectionState
{
    Unknown,
    Queued,
    Connecting,
    Connected,
    Completed,
    Failed,
    NotSupported
}
