using System.Runtime.InteropServices;
using System.Text;

namespace BleScanner.RawBle;

public class BluetoothAdapterInfo
{
    public string Name { get; set; } = "";
    public string DevicePath { get; set; } = "";
    public string Description { get; set; } = "";
    public string Manufacturer { get; set; } = "";
    public string HardwareId { get; set; } = "";
    public bool IsUsb { get; set; }
    
    public override string ToString() => !string.IsNullOrEmpty(Name) ? Name : Description;
}

public static class BluetoothAdapterEnumerator
{
    #region Native Interop
    
    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Auto)]
    private static extern IntPtr SetupDiGetClassDevs(
        ref Guid classGuid,
        IntPtr enumerator,
        IntPtr hwndParent,
        uint flags);
    
    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Auto)]
    private static extern IntPtr SetupDiGetClassDevs(
        IntPtr classGuid,
        string? enumerator,
        IntPtr hwndParent,
        uint flags);

    [DllImport("setupapi.dll", SetLastError = true)]
    private static extern bool SetupDiEnumDeviceInfo(
        IntPtr deviceInfoSet,
        uint memberIndex,
        ref SP_DEVINFO_DATA deviceInfoData);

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

    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Auto)]
    private static extern bool SetupDiGetDeviceRegistryProperty(
        IntPtr deviceInfoSet,
        ref SP_DEVINFO_DATA deviceInfoData,
        uint property,
        out uint propertyRegDataType,
        byte[]? propertyBuffer,
        uint propertyBufferSize,
        out uint requiredSize);

    [DllImport("setupapi.dll", SetLastError = true)]
    private static extern bool SetupDiDestroyDeviceInfoList(IntPtr deviceInfoSet);

    [StructLayout(LayoutKind.Sequential)]
    private struct SP_DEVINFO_DATA
    {
        public uint cbSize;
        public Guid ClassGuid;
        public uint DevInst;
        public IntPtr Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SP_DEVICE_INTERFACE_DATA
    {
        public uint cbSize;
        public Guid InterfaceClassGuid;
        public uint Flags;
        public IntPtr Reserved;
    }

    private const uint DIGCF_PRESENT = 0x02;
    private const uint DIGCF_ALLCLASSES = 0x04;
    private const uint DIGCF_DEVICEINTERFACE = 0x10;
    
    private const uint SPDRP_DEVICEDESC = 0x00;
    private const uint SPDRP_HARDWAREID = 0x01;
    private const uint SPDRP_FRIENDLYNAME = 0x0C;
    private const uint SPDRP_MFG = 0x0B;
    private const uint SPDRP_ENUMERATOR_NAME = 0x16;
    
    private static readonly IntPtr INVALID_HANDLE_VALUE = new(-1);
    
    // Bluetooth device class GUID
    private static Guid GUID_DEVCLASS_BLUETOOTH = new("E0CBF06C-CD8B-4647-BB8A-263B43F0F974");
    
    // Bluetooth radio interface GUIDs
    private static Guid GUID_BTHPORT_DEVICE_INTERFACE = new("850302A0-6EB0-43A6-B4FE-1CDE9F7F94AC");
    private static Guid GUID_BTH_DEVICE_INTERFACE = new("00F40965-E89D-4487-9890-87C3ABB211F4");
    private static Guid GUID_BLUETOOTHLE_DEVICE_INTERFACE = new("781AEE18-7733-4CE4-ADD0-91F41C67B592");
    
    #endregion

    public static List<BluetoothAdapterInfo> GetAdapters()
    {
        var adapters = new List<BluetoothAdapterInfo>();
        
        // Method 1: Enumerate Bluetooth device class
        EnumerateByClass(adapters);
        
        // Method 2: Enumerate by device interface GUIDs
        EnumerateByInterface(adapters, GUID_BTHPORT_DEVICE_INTERFACE);
        EnumerateByInterface(adapters, GUID_BTH_DEVICE_INTERFACE);
        
        // Method 3: Look for USB Bluetooth devices
        EnumerateUsbBluetooth(adapters);
        
        // Remove duplicates by device path
        var uniqueAdapters = adapters
            .GroupBy(a => a.DevicePath.ToLowerInvariant())
            .Select(g => g.First())
            .ToList();
        
        return uniqueAdapters;
    }

    private static void EnumerateByClass(List<BluetoothAdapterInfo> adapters)
    {
        var deviceInfoSet = SetupDiGetClassDevs(
            ref GUID_DEVCLASS_BLUETOOTH,
            IntPtr.Zero,
            IntPtr.Zero,
            DIGCF_PRESENT);

        if (deviceInfoSet == INVALID_HANDLE_VALUE) return;

        try
        {
            var deviceInfoData = new SP_DEVINFO_DATA();
            deviceInfoData.cbSize = (uint)Marshal.SizeOf<SP_DEVINFO_DATA>();

            uint index = 0;
            while (SetupDiEnumDeviceInfo(deviceInfoSet, index++, ref deviceInfoData))
            {
                var adapter = new BluetoothAdapterInfo
                {
                    Name = GetDeviceProperty(deviceInfoSet, ref deviceInfoData, SPDRP_FRIENDLYNAME),
                    Description = GetDeviceProperty(deviceInfoSet, ref deviceInfoData, SPDRP_DEVICEDESC),
                    Manufacturer = GetDeviceProperty(deviceInfoSet, ref deviceInfoData, SPDRP_MFG),
                    HardwareId = GetDeviceProperty(deviceInfoSet, ref deviceInfoData, SPDRP_HARDWAREID),
                    IsUsb = GetDeviceProperty(deviceInfoSet, ref deviceInfoData, SPDRP_ENUMERATOR_NAME)
                        .Equals("USB", StringComparison.OrdinalIgnoreCase)
                };
                
                // Get device path via interface enumeration
                var path = GetDeviceInterfacePath(deviceInfoSet, ref deviceInfoData, GUID_BTHPORT_DEVICE_INTERFACE);
                if (string.IsNullOrEmpty(path))
                {
                    path = GetDeviceInterfacePath(deviceInfoSet, ref deviceInfoData, GUID_BTH_DEVICE_INTERFACE);
                }
                
                if (!string.IsNullOrEmpty(path))
                {
                    adapter.DevicePath = path;
                    adapters.Add(adapter);
                }
                else if (!string.IsNullOrEmpty(adapter.Description) && 
                         adapter.Description.Contains("Bluetooth", StringComparison.OrdinalIgnoreCase))
                {
                    // Even without path, add it so user can see the device
                    adapter.DevicePath = $"\\\\?\\BTH#{index}";
                    adapters.Add(adapter);
                }
            }
        }
        finally
        {
            SetupDiDestroyDeviceInfoList(deviceInfoSet);
        }
    }

    private static void EnumerateByInterface(List<BluetoothAdapterInfo> adapters, Guid interfaceGuid)
    {
        var deviceInfoSet = SetupDiGetClassDevs(
            ref interfaceGuid,
            IntPtr.Zero,
            IntPtr.Zero,
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);

        if (deviceInfoSet == INVALID_HANDLE_VALUE) return;

        try
        {
            var interfaceData = new SP_DEVICE_INTERFACE_DATA();
            interfaceData.cbSize = (uint)Marshal.SizeOf<SP_DEVICE_INTERFACE_DATA>();

            uint index = 0;
            while (SetupDiEnumDeviceInterfaces(deviceInfoSet, IntPtr.Zero, ref interfaceGuid, index++, ref interfaceData))
            {
                var path = GetInterfaceDetailPath(deviceInfoSet, ref interfaceData);
                if (string.IsNullOrEmpty(path)) continue;
                
                // Check if already added
                if (adapters.Any(a => a.DevicePath.Equals(path, StringComparison.OrdinalIgnoreCase)))
                    continue;
                
                var adapter = new BluetoothAdapterInfo
                {
                    DevicePath = path,
                    Name = ExtractNameFromPath(path),
                    Description = "Bluetooth Radio",
                    IsUsb = path.Contains("USB", StringComparison.OrdinalIgnoreCase)
                };
                
                adapters.Add(adapter);
            }
        }
        finally
        {
            SetupDiDestroyDeviceInfoList(deviceInfoSet);
        }
    }

    private static void EnumerateUsbBluetooth(List<BluetoothAdapterInfo> adapters)
    {
        // Enumerate all USB devices and filter for Bluetooth
        var deviceInfoSet = SetupDiGetClassDevs(
            IntPtr.Zero,
            "USB",
            IntPtr.Zero,
            DIGCF_PRESENT | DIGCF_ALLCLASSES);

        if (deviceInfoSet == INVALID_HANDLE_VALUE) return;

        try
        {
            var deviceInfoData = new SP_DEVINFO_DATA();
            deviceInfoData.cbSize = (uint)Marshal.SizeOf<SP_DEVINFO_DATA>();

            uint index = 0;
            while (SetupDiEnumDeviceInfo(deviceInfoSet, index++, ref deviceInfoData))
            {
                var desc = GetDeviceProperty(deviceInfoSet, ref deviceInfoData, SPDRP_DEVICEDESC);
                var friendlyName = GetDeviceProperty(deviceInfoSet, ref deviceInfoData, SPDRP_FRIENDLYNAME);
                var hardwareId = GetDeviceProperty(deviceInfoSet, ref deviceInfoData, SPDRP_HARDWAREID);
                
                // Check if it's a Bluetooth device
                var isBluetooth = 
                    desc.Contains("Bluetooth", StringComparison.OrdinalIgnoreCase) ||
                    friendlyName.Contains("Bluetooth", StringComparison.OrdinalIgnoreCase) ||
                    hardwareId.Contains("BTH", StringComparison.OrdinalIgnoreCase) ||
                    hardwareId.Contains("BTHENUM", StringComparison.OrdinalIgnoreCase);
                
                if (!isBluetooth) continue;
                
                // Skip child devices (like "Bluetooth Device" entries)
                if (desc.Equals("Bluetooth Device", StringComparison.OrdinalIgnoreCase)) continue;
                
                var path = GetDeviceInterfacePath(deviceInfoSet, ref deviceInfoData, GUID_BTHPORT_DEVICE_INTERFACE);
                if (string.IsNullOrEmpty(path))
                {
                    path = GetDeviceInterfacePath(deviceInfoSet, ref deviceInfoData, GUID_BTH_DEVICE_INTERFACE);
                }
                
                // Check if already added
                if (!string.IsNullOrEmpty(path) && 
                    adapters.Any(a => a.DevicePath.Equals(path, StringComparison.OrdinalIgnoreCase)))
                    continue;
                
                var adapter = new BluetoothAdapterInfo
                {
                    Name = !string.IsNullOrEmpty(friendlyName) ? friendlyName : desc,
                    Description = desc,
                    Manufacturer = GetDeviceProperty(deviceInfoSet, ref deviceInfoData, SPDRP_MFG),
                    HardwareId = hardwareId,
                    DevicePath = !string.IsNullOrEmpty(path) ? path : $"USB\\{hardwareId.Split('\\').FirstOrDefault() ?? "Unknown"}",
                    IsUsb = true
                };
                
                if (!adapters.Any(a => 
                    a.Name.Equals(adapter.Name, StringComparison.OrdinalIgnoreCase) &&
                    a.Description.Equals(adapter.Description, StringComparison.OrdinalIgnoreCase)))
                {
                    adapters.Add(adapter);
                }
            }
        }
        finally
        {
            SetupDiDestroyDeviceInfoList(deviceInfoSet);
        }
    }

    private static string GetDeviceProperty(IntPtr deviceInfoSet, ref SP_DEVINFO_DATA deviceInfoData, uint property)
    {
        SetupDiGetDeviceRegistryProperty(deviceInfoSet, ref deviceInfoData, property, 
            out _, null, 0, out uint requiredSize);
        
        if (requiredSize == 0) return "";
        
        var buffer = new byte[requiredSize];
        if (SetupDiGetDeviceRegistryProperty(deviceInfoSet, ref deviceInfoData, property,
            out _, buffer, requiredSize, out _))
        {
            // Handle multi-string (REG_MULTI_SZ) - take first string
            var str = Encoding.Unicode.GetString(buffer).TrimEnd('\0');
            var firstNull = str.IndexOf('\0');
            return firstNull >= 0 ? str.Substring(0, firstNull) : str;
        }
        
        return "";
    }

    private static string GetDeviceInterfacePath(IntPtr deviceInfoSet, ref SP_DEVINFO_DATA deviceInfoData, Guid interfaceGuid)
    {
        var interfaceData = new SP_DEVICE_INTERFACE_DATA();
        interfaceData.cbSize = (uint)Marshal.SizeOf<SP_DEVICE_INTERFACE_DATA>();
        
        // Create a new device info set for this specific device's interfaces
        var interfaceSet = SetupDiGetClassDevs(
            ref interfaceGuid,
            IntPtr.Zero,
            IntPtr.Zero,
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
        
        if (interfaceSet == INVALID_HANDLE_VALUE) return "";
        
        try
        {
            uint idx = 0;
            while (SetupDiEnumDeviceInterfaces(interfaceSet, IntPtr.Zero, ref interfaceGuid, idx++, ref interfaceData))
            {
                var path = GetInterfaceDetailPath(interfaceSet, ref interfaceData);
                if (!string.IsNullOrEmpty(path)) return path;
            }
        }
        finally
        {
            SetupDiDestroyDeviceInfoList(interfaceSet);
        }
        
        return "";
    }

    private static string GetInterfaceDetailPath(IntPtr deviceInfoSet, ref SP_DEVICE_INTERFACE_DATA interfaceData)
    {
        SetupDiGetDeviceInterfaceDetail(deviceInfoSet, ref interfaceData, IntPtr.Zero, 0, out uint requiredSize, IntPtr.Zero);
        
        if (requiredSize == 0) return "";
        
        var detailData = Marshal.AllocHGlobal((int)requiredSize);
        try
        {
            // Set cbSize for SP_DEVICE_INTERFACE_DETAIL_DATA
            Marshal.WriteInt32(detailData, IntPtr.Size == 8 ? 8 : 6);
            
            if (SetupDiGetDeviceInterfaceDetail(deviceInfoSet, ref interfaceData, detailData, requiredSize, out _, IntPtr.Zero))
            {
                // DevicePath starts at offset 4
                return Marshal.PtrToStringAuto(detailData + 4) ?? "";
            }
        }
        finally
        {
            Marshal.FreeHGlobal(detailData);
        }
        
        return "";
    }

    private static string ExtractNameFromPath(string path)
    {
        // Try to extract a meaningful name from the device path
        // Example: \\?\USB#VID_0A12&PID_0001#5&12345678&0&1#{...}
        
        if (path.Contains("VID_", StringComparison.OrdinalIgnoreCase))
        {
            var vidStart = path.IndexOf("VID_", StringComparison.OrdinalIgnoreCase);
            var segment = path.Substring(vidStart);
            var endIdx = segment.IndexOf('#');
            if (endIdx > 0)
            {
                return "USB Bluetooth: " + segment.Substring(0, endIdx);
            }
        }
        
        return "Bluetooth Adapter";
    }
}
