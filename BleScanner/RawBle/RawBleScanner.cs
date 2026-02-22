using System.Collections.Concurrent;

namespace BleScanner.RawBle;

/// <summary>
/// Raw BLE scanner that uses direct HCI socket access for maximum performance.
/// Bypasses the Windows Bluetooth stack for real-time packet capture.
/// </summary>
public class RawBleScanner : IDisposable
{
    private HciSocket? _socket;
    private bool _isScanning;
    private bool _disposed;
    
    private readonly ConcurrentDictionary<string, RawBleDevice> _devices = new();
    private readonly ConcurrentQueue<HciPacket> _packetQueue = new();
    
    public event Action<RawBleDevice>? OnDeviceDiscovered;
    public event Action<RawBleDevice>? OnDeviceUpdated;
    public event Action<HciPacket>? OnRawPacket;
    public event Action<string>? OnError;
    public event Action<string>? OnLog;
    
    public bool IsScanning => _isScanning;
    public IReadOnlyDictionary<string, RawBleDevice> Devices => _devices;
    
    public bool Start(string? devicePath = null)
    {
        if (_isScanning) return true;
        
        try
        {
            _socket = new HciSocket();
            _socket.OnPacketReceived += HandlePacket;
            _socket.OnError += error => OnError?.Invoke(error);
            _socket.OnLog += log => OnLog?.Invoke(log);
            
            if (!_socket.Open(devicePath))
            {
                OnError?.Invoke("Failed to open HCI socket. Make sure Bluetooth is enabled and you have admin rights.");
                return false;
            }
            
            OnLog?.Invoke($"HCI socket opened: {_socket.DevicePath}");
            
            // Configure scan parameters for fastest possible scanning
            // Scan interval = 0x0004 (2.5ms), Scan window = 0x0004 (2.5ms) = 100% duty cycle
            if (!_socket.SetLeScanParameters(
                scanType: 0x01,      // Active scanning
                scanInterval: 0x0004, // 2.5ms (minimum)
                scanWindow: 0x0004,   // 2.5ms (100% duty cycle)
                ownAddressType: 0x00,
                filterPolicy: 0x00))
            {
                OnLog?.Invoke("Warning: Could not set scan parameters");
            }
            else
            {
                OnLog?.Invoke("Scan parameters set: 2.5ms interval, 100% duty cycle");
            }
            
            // Enable scanning without duplicate filtering for real-time updates
            if (!_socket.SetLeScanEnable(true, filterDuplicates: false))
            {
                OnLog?.Invoke("Warning: Could not enable LE scan via HCI command");
            }
            else
            {
                OnLog?.Invoke("LE scanning enabled");
            }
            
            _isScanning = true;
            OnLog?.Invoke("Raw BLE scanner started");
            return true;
        }
        catch (Exception ex)
        {
            OnError?.Invoke($"Failed to start raw scanner: {ex.Message}");
            return false;
        }
    }
    
    public void Stop()
    {
        if (!_isScanning) return;
        
        try
        {
            _socket?.SetLeScanEnable(false);
            _socket?.Dispose();
            _socket = null;
        }
        catch { }
        
        _isScanning = false;
        OnLog?.Invoke("Raw BLE scanner stopped");
    }
    
    private void HandlePacket(HciPacket packet)
    {
        OnRawPacket?.Invoke(packet);
        
        if (packet.IsAdvertisingReport && packet.Address != null)
        {
            var address = packet.AddressString;
            var now = DateTime.UtcNow;
            
            if (_devices.TryGetValue(address, out var device))
            {
                device.Update(packet, now);
                OnDeviceUpdated?.Invoke(device);
            }
            else
            {
                device = new RawBleDevice(address, packet, now);
                if (_devices.TryAdd(address, device))
                {
                    OnDeviceDiscovered?.Invoke(device);
                }
            }
        }
    }
    
    public void Clear()
    {
        _devices.Clear();
    }
    
    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        
        Stop();
    }
}

public class RawBleDevice
{
    public string Address { get; }
    public byte AddressType { get; private set; }
    public string Name { get; private set; } = "Unknown";
    public sbyte Rssi { get; private set; }
    public DateTime FirstSeen { get; }
    public DateTime LastSeen { get; private set; }
    public int PacketCount { get; private set; }
    
    public ushort? ManufacturerId { get; private set; }
    public byte[]? ManufacturerData { get; private set; }
    public List<Guid> ServiceUuids { get; } = new();
    public byte? TxPower { get; private set; }
    public byte? Flags { get; private set; }
    public ushort? Appearance { get; private set; }
    
    public List<RawPacketRecord> RecentPackets { get; } = new();
    public List<sbyte> RssiHistory { get; } = new();
    
    private const int MaxRecentPackets = 100;
    private const int MaxRssiHistory = 500;
    
    private readonly object _lock = new();

    public RawBleDevice(string address, HciPacket packet, DateTime timestamp)
    {
        Address = address;
        FirstSeen = timestamp;
        Update(packet, timestamp);
    }

    public void Update(HciPacket packet, DateTime timestamp)
    {
        lock (_lock)
        {
            LastSeen = timestamp;
            PacketCount++;
            AddressType = packet.AddressType;
            Rssi = packet.Rssi;
            
            RssiHistory.Add(packet.Rssi);
            if (RssiHistory.Count > MaxRssiHistory)
            {
                RssiHistory.RemoveAt(0);
            }
            
            var record = new RawPacketRecord
            {
                Timestamp = timestamp,
                Rssi = packet.Rssi,
                RawData = packet.RawData ?? Array.Empty<byte>(),
                AdvertisingData = packet.AdvertisingData ?? Array.Empty<byte>(),
                EventType = packet.AdvertisingEventType
            };
            
            RecentPackets.Add(record);
            if (RecentPackets.Count > MaxRecentPackets)
            {
                RecentPackets.RemoveAt(0);
            }
            
            // Parse advertisement data
            if (packet.ParsedAdData != null)
            {
                foreach (var ad in packet.ParsedAdData)
                {
                    switch (ad.Type)
                    {
                        case AdType.CompleteLocalName:
                        case AdType.ShortenedLocalName:
                            var name = System.Text.Encoding.UTF8.GetString(ad.Data);
                            if (!string.IsNullOrEmpty(name))
                            {
                                Name = name;
                            }
                            break;
                            
                        case AdType.ManufacturerSpecificData:
                            if (ad.Data.Length >= 2)
                            {
                                ManufacturerId = (ushort)(ad.Data[0] | (ad.Data[1] << 8));
                                ManufacturerData = new byte[ad.Data.Length - 2];
                                Array.Copy(ad.Data, 2, ManufacturerData, 0, ManufacturerData.Length);
                            }
                            break;
                            
                        case AdType.TxPowerLevel:
                            if (ad.Data.Length >= 1)
                            {
                                TxPower = ad.Data[0];
                            }
                            break;
                            
                        case AdType.Flags:
                            if (ad.Data.Length >= 1)
                            {
                                Flags = ad.Data[0];
                            }
                            break;
                            
                        case AdType.Appearance:
                            if (ad.Data.Length >= 2)
                            {
                                Appearance = (ushort)(ad.Data[0] | (ad.Data[1] << 8));
                            }
                            break;
                    }
                }
                
                var uuids = packet.GetServiceUuids();
                foreach (var uuid in uuids)
                {
                    if (!ServiceUuids.Contains(uuid))
                    {
                        ServiceUuids.Add(uuid);
                    }
                }
            }
        }
    }
    
    public double AverageRssi => RssiHistory.Count > 0 ? RssiHistory.Average(r => r) : Rssi;
    public sbyte MinRssi => RssiHistory.Count > 0 ? RssiHistory.Min() : Rssi;
    public sbyte MaxRssi => RssiHistory.Count > 0 ? RssiHistory.Max() : Rssi;
    public double PacketsPerSecond => PacketCount / Math.Max(1, (LastSeen - FirstSeen).TotalSeconds);
}

public class RawPacketRecord
{
    public DateTime Timestamp { get; set; }
    public sbyte Rssi { get; set; }
    public byte[] RawData { get; set; } = Array.Empty<byte>();
    public byte[] AdvertisingData { get; set; } = Array.Empty<byte>();
    public byte EventType { get; set; }
    
    public string RawHex => BitConverter.ToString(RawData).Replace("-", " ");
    public string AdvertisingHex => BitConverter.ToString(AdvertisingData).Replace("-", " ");
}
