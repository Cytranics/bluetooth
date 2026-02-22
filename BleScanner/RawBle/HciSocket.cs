using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace BleScanner.RawBle;

/// <summary>
/// Raw HCI socket implementation for direct Bluetooth controller access.
/// On Windows, we use the Bluetooth HCI transport via DeviceIoControl.
/// </summary>
public unsafe class HciSocket : IDisposable
{
    private IntPtr _deviceHandle = IntPtr.Zero;
    private bool _disposed;
    private readonly CancellationTokenSource _cts = new();
    private Thread? _readThread;
    private string? _selectedDevicePath;
    
    public event Action<HciPacket>? OnPacketReceived;
    public event Action<string>? OnError;
    public event Action<string>? OnLog;
    public bool IsOpen => _deviceHandle != IntPtr.Zero;
    public string? DevicePath => _selectedDevicePath;

    #region Native Interop
    
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    private static extern IntPtr CreateFile(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(
        IntPtr hDevice,
        uint dwIoControlCode,
        byte* lpInBuffer,
        uint nInBufferSize,
        byte* lpOutBuffer,
        uint nOutBufferSize,
        out uint lpBytesReturned,
        IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadFile(
        IntPtr hFile,
        byte* lpBuffer,
        uint nNumberOfBytesToRead,
        out uint lpNumberOfBytesRead,
        IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool WriteFile(
        IntPtr hFile,
        byte* lpBuffer,
        uint nNumberOfBytesToWrite,
        out uint lpNumberOfBytesWritten,
        IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Auto)]
    private static extern IntPtr SetupDiGetClassDevs(
        ref Guid classGuid,
        IntPtr enumerator,
        IntPtr hwndParent,
        uint flags);

    [DllImport("setupapi.dll", SetLastError = true)]
    private static extern bool SetupDiEnumDeviceInterfaces(
        IntPtr deviceInfoSet,
        IntPtr deviceInfoData,
        ref Guid interfaceClassGuid,
        uint memberIndex,
        ref SP_DEVICE_INTERFACE_DATA deviceInterfaceData);

    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Auto)]
    private static extern bool SetupDiGetDeviceInterfaceDetail(
        IntPtr deviceInfoSet,
        ref SP_DEVICE_INTERFACE_DATA deviceInterfaceData,
        IntPtr deviceInterfaceDetailData,
        uint deviceInterfaceDetailDataSize,
        out uint requiredSize,
        IntPtr deviceInfoData);

    [DllImport("setupapi.dll", SetLastError = true)]
    private static extern bool SetupDiDestroyDeviceInfoList(IntPtr deviceInfoSet);

    [StructLayout(LayoutKind.Sequential)]
    private struct SP_DEVICE_INTERFACE_DATA
    {
        public uint cbSize;
        public Guid InterfaceClassGuid;
        public uint Flags;
        public IntPtr Reserved;
    }

    private const uint GENERIC_READ = 0x80000000;
    private const uint GENERIC_WRITE = 0x40000000;
    private const uint FILE_SHARE_READ = 0x00000001;
    private const uint FILE_SHARE_WRITE = 0x00000002;
    private const uint OPEN_EXISTING = 3;
    private const uint FILE_ATTRIBUTE_NORMAL = 0x80;
    private const uint FILE_FLAG_OVERLAPPED = 0x40000000;
    private const uint DIGCF_PRESENT = 0x02;
    private const uint DIGCF_DEVICEINTERFACE = 0x10;
    private static readonly IntPtr INVALID_HANDLE_VALUE = new(-1);

    // Bluetooth HCI IOCTL codes
    private const uint IOCTL_BTH_GET_LOCAL_INFO = 0x410000;
    private const uint IOCTL_BTH_HCI_VENDOR_COMMAND = 0x410044;
    
    // Bluetooth device interface GUID
    private static Guid GUID_BTHPORT_DEVICE_INTERFACE = new("850302A0-6EB0-43A6-B4FE-1CDE9F7F94AC");
    private static Guid GUID_BTH_DEVICE_INTERFACE = new("00F40965-E89D-4487-9890-87C3ABB211F4");

    #endregion

    public bool Open(string? devicePath = null)
    {
        try
        {
            _selectedDevicePath = devicePath;
            
            if (string.IsNullOrEmpty(_selectedDevicePath))
            {
                _selectedDevicePath = FindBluetoothDevice();
            }
            
            if (string.IsNullOrEmpty(_selectedDevicePath))
            {
                OnError?.Invoke("No Bluetooth device found");
                return false;
            }
            
            OnLog?.Invoke($"Opening device: {_selectedDevicePath}");

            _deviceHandle = CreateFile(
                _selectedDevicePath,
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                IntPtr.Zero,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                IntPtr.Zero);

            if (_deviceHandle == INVALID_HANDLE_VALUE)
            {
                var error = Marshal.GetLastWin32Error();
                OnError?.Invoke($"Failed to open Bluetooth device: Win32 error {error} ({GetWin32ErrorMessage(error)})");
                _deviceHandle = IntPtr.Zero;
                return false;
            }
            
            OnLog?.Invoke("Device opened successfully");

            _readThread = new Thread(ReadLoop)
            {
                IsBackground = true,
                Priority = ThreadPriority.Highest,
                Name = "HCI Read"
            };
            _readThread.Start();

            return true;
        }
        catch (Exception ex)
        {
            OnError?.Invoke($"Failed to open HCI socket: {ex.Message}");
            return false;
        }
    }
    
    private static string GetWin32ErrorMessage(int error) => error switch
    {
        2 => "File not found",
        5 => "Access denied - try running as Administrator",
        32 => "Device is in use by another process",
        87 => "Invalid parameter",
        1168 => "Device not found",
        _ => $"Error code {error}"
    };

    private string? FindBluetoothDevice()
    {
        var deviceInfoSet = SetupDiGetClassDevs(
            ref GUID_BTHPORT_DEVICE_INTERFACE,
            IntPtr.Zero,
            IntPtr.Zero,
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);

        if (deviceInfoSet == INVALID_HANDLE_VALUE)
        {
            // Try alternate GUID
            deviceInfoSet = SetupDiGetClassDevs(
                ref GUID_BTH_DEVICE_INTERFACE,
                IntPtr.Zero,
                IntPtr.Zero,
                DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
                
            if (deviceInfoSet == INVALID_HANDLE_VALUE)
                return null;
        }

        try
        {
            var interfaceData = new SP_DEVICE_INTERFACE_DATA();
            interfaceData.cbSize = (uint)Marshal.SizeOf<SP_DEVICE_INTERFACE_DATA>();

            if (!SetupDiEnumDeviceInterfaces(deviceInfoSet, IntPtr.Zero, ref GUID_BTHPORT_DEVICE_INTERFACE, 0, ref interfaceData))
            {
                if (!SetupDiEnumDeviceInterfaces(deviceInfoSet, IntPtr.Zero, ref GUID_BTH_DEVICE_INTERFACE, 0, ref interfaceData))
                    return null;
            }

            SetupDiGetDeviceInterfaceDetail(deviceInfoSet, ref interfaceData, IntPtr.Zero, 0, out uint requiredSize, IntPtr.Zero);

            var detailData = Marshal.AllocHGlobal((int)requiredSize);
            try
            {
                Marshal.WriteInt32(detailData, IntPtr.Size == 8 ? 8 : 6);

                if (SetupDiGetDeviceInterfaceDetail(deviceInfoSet, ref interfaceData, detailData, requiredSize, out _, IntPtr.Zero))
                {
                    var devicePath = Marshal.PtrToStringAuto(detailData + 4);
                    return devicePath;
                }
            }
            finally
            {
                Marshal.FreeHGlobal(detailData);
            }
        }
        finally
        {
            SetupDiDestroyDeviceInfoList(deviceInfoSet);
        }

        return null;
    }

    private void ReadLoop()
    {
        var buffer = new byte[4096];
        
        fixed (byte* pBuffer = buffer)
        {
            while (!_cts.Token.IsCancellationRequested && _deviceHandle != IntPtr.Zero)
            {
                try
                {
                    if (ReadFile(_deviceHandle, pBuffer, (uint)buffer.Length, out uint bytesRead, IntPtr.Zero))
                    {
                        if (bytesRead > 0)
                        {
                            var data = new byte[bytesRead];
                            Marshal.Copy((IntPtr)pBuffer, data, 0, (int)bytesRead);
                            
                            var packet = ParseHciPacket(data);
                            if (packet != null)
                            {
                                OnPacketReceived?.Invoke(packet);
                            }
                        }
                    }
                    else
                    {
                        Thread.Sleep(1);
                    }
                }
                catch (Exception ex)
                {
                    OnError?.Invoke($"Read error: {ex.Message}");
                    Thread.Sleep(10);
                }
            }
        }
    }

    public bool SendCommand(byte ogf, ushort ocf, byte[] parameters)
    {
        if (_deviceHandle == IntPtr.Zero) return false;

        var opcode = (ushort)((ogf << 10) | ocf);
        var packet = new byte[4 + parameters.Length];
        packet[0] = 0x01; // HCI Command packet type
        packet[1] = (byte)(opcode & 0xFF);
        packet[2] = (byte)(opcode >> 8);
        packet[3] = (byte)parameters.Length;
        Array.Copy(parameters, 0, packet, 4, parameters.Length);

        fixed (byte* pPacket = packet)
        {
            return WriteFile(_deviceHandle, pPacket, (uint)packet.Length, out _, IntPtr.Zero);
        }
    }

    public bool SetLeScanEnable(bool enable, bool filterDuplicates = false)
    {
        // LE Set Scan Enable: OGF=0x08, OCF=0x000C
        var parameters = new byte[] { (byte)(enable ? 1 : 0), (byte)(filterDuplicates ? 1 : 0) };
        return SendCommand(0x08, 0x000C, parameters);
    }

    public bool SetLeScanParameters(byte scanType = 0x01, ushort scanInterval = 0x0010, ushort scanWindow = 0x0010, 
        byte ownAddressType = 0x00, byte filterPolicy = 0x00)
    {
        // LE Set Scan Parameters: OGF=0x08, OCF=0x000B
        var parameters = new byte[7];
        parameters[0] = scanType;           // 0x00=passive, 0x01=active
        parameters[1] = (byte)(scanInterval & 0xFF);
        parameters[2] = (byte)(scanInterval >> 8);
        parameters[3] = (byte)(scanWindow & 0xFF);
        parameters[4] = (byte)(scanWindow >> 8);
        parameters[5] = ownAddressType;     // 0x00=public
        parameters[6] = filterPolicy;       // 0x00=accept all
        
        return SendCommand(0x08, 0x000B, parameters);
    }

    private HciPacket? ParseHciPacket(byte[] data)
    {
        if (data.Length < 1) return null;

        var packetType = (HciPacketType)data[0];
        
        return packetType switch
        {
            HciPacketType.Event => ParseEventPacket(data),
            HciPacketType.AclData => ParseAclPacket(data),
            HciPacketType.Command => ParseCommandPacket(data),
            _ => new HciPacket
            {
                Type = packetType,
                RawData = data,
                Timestamp = DateTime.UtcNow
            }
        };
    }

    private HciPacket ParseEventPacket(byte[] data)
    {
        if (data.Length < 3) return new HciPacket { Type = HciPacketType.Event, RawData = data, Timestamp = DateTime.UtcNow };

        var eventCode = data[1];
        var paramLength = data[2];

        var packet = new HciPacket
        {
            Type = HciPacketType.Event,
            EventCode = eventCode,
            RawData = data,
            Timestamp = DateTime.UtcNow
        };

        // LE Meta Event
        if (eventCode == 0x3E && data.Length > 4)
        {
            var subEvent = data[3];
            packet.SubEventCode = subEvent;

            // LE Advertising Report (0x02)
            if (subEvent == 0x02 && data.Length > 14)
            {
                packet.IsAdvertisingReport = true;
                ParseAdvertisingReport(packet, data, 4);
            }
            // LE Extended Advertising Report (0x0D)
            else if (subEvent == 0x0D && data.Length > 26)
            {
                packet.IsAdvertisingReport = true;
                ParseExtendedAdvertisingReport(packet, data, 4);
            }
        }

        return packet;
    }

    private void ParseAdvertisingReport(HciPacket packet, byte[] data, int offset)
    {
        if (offset >= data.Length) return;

        var numReports = data[offset++];
        if (numReports < 1 || offset >= data.Length) return;

        packet.AdvertisingEventType = data[offset++];
        packet.AddressType = data[offset++];

        // BD_ADDR (6 bytes, little-endian)
        if (offset + 6 > data.Length) return;
        packet.Address = new byte[6];
        Array.Copy(data, offset, packet.Address, 0, 6);
        offset += 6;

        // Data length
        if (offset >= data.Length) return;
        var dataLength = data[offset++];

        // Advertisement data
        if (offset + dataLength > data.Length) return;
        packet.AdvertisingData = new byte[dataLength];
        Array.Copy(data, offset, packet.AdvertisingData, 0, dataLength);
        offset += dataLength;

        // Parse AD structures
        packet.ParsedAdData = ParseAdStructures(packet.AdvertisingData);

        // RSSI (signed byte)
        if (offset < data.Length)
        {
            packet.Rssi = (sbyte)data[offset];
        }
    }

    private void ParseExtendedAdvertisingReport(HciPacket packet, byte[] data, int offset)
    {
        if (offset >= data.Length) return;

        var numReports = data[offset++];
        if (numReports < 1) return;

        // Event type (2 bytes)
        if (offset + 2 > data.Length) return;
        packet.AdvertisingEventType = (byte)(data[offset] | (data[offset + 1] << 8));
        offset += 2;

        // Address type
        if (offset >= data.Length) return;
        packet.AddressType = data[offset++];

        // BD_ADDR
        if (offset + 6 > data.Length) return;
        packet.Address = new byte[6];
        Array.Copy(data, offset, packet.Address, 0, 6);
        offset += 6;

        // Primary/Secondary PHY, Advertising SID, TX Power
        offset += 4;

        // RSSI
        if (offset >= data.Length) return;
        packet.Rssi = (sbyte)data[offset++];

        // Periodic advertising interval
        offset += 2;

        // Direct address type and address
        offset += 7;

        // Data length
        if (offset >= data.Length) return;
        var dataLength = data[offset++];

        // Advertisement data
        if (offset + dataLength <= data.Length)
        {
            packet.AdvertisingData = new byte[dataLength];
            Array.Copy(data, offset, packet.AdvertisingData, 0, dataLength);
            packet.ParsedAdData = ParseAdStructures(packet.AdvertisingData);
        }
    }

    private List<AdStructure> ParseAdStructures(byte[] data)
    {
        var structures = new List<AdStructure>();
        var offset = 0;

        while (offset < data.Length)
        {
            var length = data[offset++];
            if (length == 0 || offset + length > data.Length) break;

            var type = data[offset];
            var value = new byte[length - 1];
            Array.Copy(data, offset + 1, value, 0, length - 1);

            structures.Add(new AdStructure
            {
                Type = (AdType)type,
                Data = value
            });

            offset += length;
        }

        return structures;
    }

    private HciPacket ParseAclPacket(byte[] data)
    {
        return new HciPacket
        {
            Type = HciPacketType.AclData,
            RawData = data,
            Timestamp = DateTime.UtcNow
        };
    }

    private HciPacket ParseCommandPacket(byte[] data)
    {
        return new HciPacket
        {
            Type = HciPacketType.Command,
            RawData = data,
            Timestamp = DateTime.UtcNow
        };
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;

        _cts.Cancel();
        _readThread?.Join(1000);

        if (_deviceHandle != IntPtr.Zero)
        {
            CloseHandle(_deviceHandle);
            _deviceHandle = IntPtr.Zero;
        }

        _cts.Dispose();
    }
}

public enum HciPacketType : byte
{
    Command = 0x01,
    AclData = 0x02,
    SyncData = 0x03,
    Event = 0x04,
    IsoData = 0x05
}

public class HciPacket
{
    public HciPacketType Type { get; set; }
    public byte EventCode { get; set; }
    public byte SubEventCode { get; set; }
    public byte[]? RawData { get; set; }
    public DateTime Timestamp { get; set; }
    
    // Advertising specific
    public bool IsAdvertisingReport { get; set; }
    public byte AdvertisingEventType { get; set; }
    public byte AddressType { get; set; }
    public byte[]? Address { get; set; }
    public byte[]? AdvertisingData { get; set; }
    public sbyte Rssi { get; set; }
    public List<AdStructure>? ParsedAdData { get; set; }

    public string AddressString => Address != null 
        ? $"{Address[5]:X2}:{Address[4]:X2}:{Address[3]:X2}:{Address[2]:X2}:{Address[1]:X2}:{Address[0]:X2}"
        : "Unknown";

    public string GetLocalName()
    {
        var nameStruct = ParsedAdData?.FirstOrDefault(s => 
            s.Type == AdType.CompleteLocalName || s.Type == AdType.ShortenedLocalName);
        return nameStruct != null ? System.Text.Encoding.UTF8.GetString(nameStruct.Data) : "";
    }

    public (ushort CompanyId, byte[] Data)? GetManufacturerData()
    {
        var mfgStruct = ParsedAdData?.FirstOrDefault(s => s.Type == AdType.ManufacturerSpecificData);
        if (mfgStruct != null && mfgStruct.Data.Length >= 2)
        {
            var companyId = (ushort)(mfgStruct.Data[0] | (mfgStruct.Data[1] << 8));
            var data = new byte[mfgStruct.Data.Length - 2];
            Array.Copy(mfgStruct.Data, 2, data, 0, data.Length);
            return (companyId, data);
        }
        return null;
    }

    public List<Guid> GetServiceUuids()
    {
        var uuids = new List<Guid>();
        if (ParsedAdData == null) return uuids;

        foreach (var ad in ParsedAdData)
        {
            switch (ad.Type)
            {
                case AdType.IncompleteList16BitServiceUuids:
                case AdType.CompleteList16BitServiceUuids:
                    for (int i = 0; i + 1 < ad.Data.Length; i += 2)
                    {
                        var uuid16 = (ushort)(ad.Data[i] | (ad.Data[i + 1] << 8));
                        uuids.Add(new Guid($"0000{uuid16:X4}-0000-1000-8000-00805F9B34FB"));
                    }
                    break;
                case AdType.IncompleteList128BitServiceUuids:
                case AdType.CompleteList128BitServiceUuids:
                    for (int i = 0; i + 15 < ad.Data.Length; i += 16)
                    {
                        var guidBytes = new byte[16];
                        Array.Copy(ad.Data, i, guidBytes, 0, 16);
                        uuids.Add(new Guid(guidBytes));
                    }
                    break;
            }
        }

        return uuids;
    }
}

public class AdStructure
{
    public AdType Type { get; set; }
    public byte[] Data { get; set; } = Array.Empty<byte>();
}

public enum AdType : byte
{
    Flags = 0x01,
    IncompleteList16BitServiceUuids = 0x02,
    CompleteList16BitServiceUuids = 0x03,
    IncompleteList32BitServiceUuids = 0x04,
    CompleteList32BitServiceUuids = 0x05,
    IncompleteList128BitServiceUuids = 0x06,
    CompleteList128BitServiceUuids = 0x07,
    ShortenedLocalName = 0x08,
    CompleteLocalName = 0x09,
    TxPowerLevel = 0x0A,
    ClassOfDevice = 0x0D,
    SimplePairingHashC = 0x0E,
    SimplePairingRandomizerR = 0x0F,
    SecurityManagerTkValue = 0x10,
    SecurityManagerOobFlags = 0x11,
    SlaveConnectionIntervalRange = 0x12,
    ServiceSolicitation16BitUuids = 0x14,
    ServiceSolicitation128BitUuids = 0x15,
    ServiceData16BitUuid = 0x16,
    PublicTargetAddress = 0x17,
    RandomTargetAddress = 0x18,
    Appearance = 0x19,
    AdvertisingInterval = 0x1A,
    LeBluetoothDeviceAddress = 0x1B,
    LeRole = 0x1C,
    SimplePairingHashC256 = 0x1D,
    SimplePairingRandomizerR256 = 0x1E,
    ServiceSolicitation32BitUuids = 0x1F,
    ServiceData32BitUuid = 0x20,
    ServiceData128BitUuid = 0x21,
    LeSecureConnectionsConfirmationValue = 0x22,
    LeSecureConnectionsRandomValue = 0x23,
    Uri = 0x24,
    IndoorPositioning = 0x25,
    TransportDiscoveryData = 0x26,
    LeSupportedFeatures = 0x27,
    ChannelMapUpdateIndication = 0x28,
    PbAdv = 0x29,
    MeshMessage = 0x2A,
    MeshBeacon = 0x2B,
    BigInfo = 0x2C,
    BroadcastCode = 0x2D,
    ManufacturerSpecificData = 0xFF
}
