namespace BleScanner.AppleContinuity;

/// <summary>
/// Decodes Apple Continuity Protocol BLE advertisements.
/// Reference: https://github.com/furiousMAC/continuity
/// </summary>
public static class AppleDecoder
{
    public const ushort AppleCompanyId = 0x004C;

    public static bool IsAppleDevice(ushort companyId) => companyId == AppleCompanyId;

    public static AppleContinuityData? Decode(byte[] manufacturerData)
    {
        if (manufacturerData == null || manufacturerData.Length < 2)
            return null;

        var result = new AppleContinuityData();
        var offset = 0;

        while (offset + 2 <= manufacturerData.Length)
        {
            var type = manufacturerData[offset];
            var length = manufacturerData[offset + 1];

            if (offset + 2 + length > manufacturerData.Length)
                break;

            var data = new byte[length];
            Array.Copy(manufacturerData, offset + 2, data, 0, length);

            DecodeMessage(result, type, data);

            offset += 2 + length;
        }

        return result;
    }

    private static void DecodeMessage(AppleContinuityData result, byte type, byte[] data)
    {
        result.MessageTypes.Add((AppleMessageType)type);

        switch ((AppleMessageType)type)
        {
            case AppleMessageType.AirPrint:
                DecodeAirPrint(result, data);
                break;

            case AppleMessageType.AirDrop:
                DecodeAirDrop(result, data);
                break;

            case AppleMessageType.HomeKit:
                DecodeHomeKit(result, data);
                break;

            case AppleMessageType.ProximityPairing:
                DecodeProximityPairing(result, data);
                break;

            case AppleMessageType.HeySiri:
                DecodeHeySiri(result, data);
                break;

            case AppleMessageType.AirPlay:
                DecodeAirPlay(result, data);
                break;

            case AppleMessageType.MagicSwitch:
                DecodeMagicSwitch(result, data);
                break;

            case AppleMessageType.Handoff:
                DecodeHandoff(result, data);
                break;

            case AppleMessageType.NearbyAction:
                DecodeNearbyAction(result, data);
                break;

            case AppleMessageType.NearbyInfo:
                DecodeNearbyInfo(result, data);
                break;

            case AppleMessageType.FindMy:
                DecodeFindMy(result, data);
                break;
        }
    }

    private static void DecodeNearbyInfo(AppleContinuityData result, byte[] data)
    {
        if (data.Length < 2) return;

        // Status flags byte
        var statusFlags = data[0];
        result.ActivityLevel = (ActivityLevel)((statusFlags >> 4) & 0x03);
        
        // Action code
        var actionCode = data[1];
        result.ActionCode = actionCode;

        // Decode status flags (byte 0)
        // Bits 0-3: Activity level
        // Bit 4: AirPods in case
        // Bit 5: Screen on/off (inverted - 0 = screen on)
        // Bit 6: Unknown
        // Bit 7: Unknown

        result.IsScreenOn = (statusFlags & 0x20) == 0; // Bit 5 = 0 means screen ON
        result.IsScreenLocked = (statusFlags & 0x10) != 0; // Approximate - activity related
        
        // iOS device status from lower nibble
        var lowerNibble = statusFlags & 0x0F;
        result.DeviceStatus = DecodeDeviceStatus(lowerNibble);

        // Action codes tell us what the device is doing
        result.ActionDescription = DecodeActionCode(actionCode);

        if (data.Length >= 5)
        {
            // iOS version info and more state
            result.HasAdditionalData = true;
        }
    }

    private static void DecodeNearbyAction(AppleContinuityData result, byte[] data)
    {
        if (data.Length < 1) return;

        var actionFlags = data[0];
        result.NearbyActionType = (NearbyActionType)(actionFlags & 0x7F);
        
        // Decode specific actions
        result.ActionDescription = result.NearbyActionType switch
        {
            NearbyActionType.AppleTVSetup => "Apple TV Setup",
            NearbyActionType.AppleTVPair => "Apple TV Pairing",
            NearbyActionType.AppleTVHomeKitSetup => "Apple TV HomeKit Setup",
            NearbyActionType.AppleTVKeyboard => "Apple TV Keyboard Input",
            NearbyActionType.HomePodSetup => "HomePod Setup",
            NearbyActionType.SetupNewPhone => "Setup New iPhone",
            NearbyActionType.TransferPhone => "Transfer to New iPhone",
            NearbyActionType.SetupNewiPhone => "Setup New iPhone (Direct)",
            NearbyActionType.TVProviderSignIn => "TV Provider Sign In",
            NearbyActionType.WatchSetup => "Apple Watch Setup",
            NearbyActionType.WiFiPassword => "WiFi Password Sharing",
            NearbyActionType.JoinHotspot => "Personal Hotspot Join",
            _ => $"Unknown Action (0x{(byte)result.NearbyActionType:X2})"
        };

        if (data.Length >= 4)
        {
            // Authentication tag present
            result.HasAuthTag = true;
        }
    }

    private static void DecodeProximityPairing(AppleContinuityData result, byte[] data)
    {
        if (data.Length < 1) return;

        // First byte contains device model info
        var deviceModel = data[0];
        result.DeviceModel = DecodeDeviceModel(deviceModel);
        result.DeviceModelCode = deviceModel;

        if (data.Length >= 2)
        {
            // Status byte
            var status = data[1];
            result.IsPaired = (status & 0x01) != 0;
            
            // UTP (Universal Transport Protocol) flags
            result.UtpFlags = status;
        }

        if (data.Length >= 3)
        {
            // Battery levels (for AirPods)
            result.BatteryLevel = data[2] & 0x7F;
            result.IsCharging = (data[2] & 0x80) != 0;
        }

        if (data.Length >= 6)
        {
            // Individual battery levels for L/R AirPods and Case
            if (data.Length >= 4) result.BatteryLeftPod = (data[3] & 0xF0) >> 4;
            if (data.Length >= 4) result.BatteryRightPod = data[3] & 0x0F;
            if (data.Length >= 5) result.BatteryCase = (data[4] & 0xF0) >> 4;
            
            // Charging status
            if (data.Length >= 5)
            {
                var chargingStatus = data[4] & 0x0F;
                result.IsLeftPodCharging = (chargingStatus & 0x01) != 0;
                result.IsRightPodCharging = (chargingStatus & 0x02) != 0;
                result.IsCaseCharging = (chargingStatus & 0x04) != 0;
            }

            // Lid open status
            if (data.Length >= 6)
            {
                result.IsLidOpen = (data[5] & 0x01) != 0;
            }
        }
    }

    private static void DecodeHandoff(AppleContinuityData result, byte[] data)
    {
        if (data.Length < 2) return;

        // Clipboard version
        var clipboardVersion = data[0];
        result.ClipboardVersion = clipboardVersion;

        // Sequence number
        if (data.Length >= 3)
        {
            result.HandoffSequence = (ushort)((data[1] << 8) | data[2]);
        }

        // Activity type
        if (data.Length >= 4)
        {
            result.ActivityType = data[3];
            result.ActionDescription = "Handoff Active";
        }
    }

    private static void DecodeHeySiri(AppleContinuityData result, byte[] data)
    {
        result.IsSiriActive = true;
        
        if (data.Length >= 2)
        {
            result.SiriPerceptionConfidence = data[0];
            result.SiriDeviceClass = data[1];
        }
    }

    private static void DecodeAirDrop(AppleContinuityData result, byte[] data)
    {
        result.IsAirDropActive = true;
        
        if (data.Length >= 8)
        {
            // AirDrop hash (first 2 bytes of contacts hash)
            result.AirDropHash = new byte[Math.Min(8, data.Length)];
            Array.Copy(data, result.AirDropHash, result.AirDropHash.Length);
        }
    }

    private static void DecodeAirPlay(AppleContinuityData result, byte[] data)
    {
        result.IsAirPlayActive = true;
        
        if (data.Length >= 1)
        {
            result.AirPlayFlags = data[0];
        }
    }

    private static void DecodeAirPrint(AppleContinuityData result, byte[] data)
    {
        result.IsAirPrintDevice = true;
    }

    private static void DecodeHomeKit(AppleContinuityData result, byte[] data)
    {
        result.IsHomeKitDevice = true;
        
        if (data.Length >= 1)
        {
            result.HomeKitStatus = data[0];
            result.HomeKitPaired = (data[0] & 0x01) != 0;
        }
    }

    private static void DecodeMagicSwitch(AppleContinuityData result, byte[] data)
    {
        result.IsMagicSwitchActive = true;
        
        if (data.Length >= 2)
        {
            result.MagicSwitchConfidence = data[0];
            result.MagicSwitchDeviceIndex = data[1];
        }
    }

    private static void DecodeFindMy(AppleContinuityData result, byte[] data)
    {
        result.IsFindMyDevice = true;
        
        if (data.Length >= 2)
        {
            result.FindMyStatus = data[0];
            result.FindMyMaintained = (data[0] & 0x04) != 0;
        }
    }

    private static string DecodeDeviceStatus(int status) => status switch
    {
        0x00 => "Idle",
        0x01 => "Active - Music Playing",
        0x02 => "Active - Call",
        0x03 => "Active - Lock Screen",
        0x05 => "Active - Home Screen",
        0x07 => "Active - Screen Off",
        0x09 => "Active - Watching Video",
        0x0A => "Active - Navigation",
        0x0B => "Active - In App",
        0x0D => "Driving Focus",
        0x0E => "Phone Off",
        _ => $"Unknown (0x{status:X2})"
    };

    private static string DecodeActionCode(byte code) => code switch
    {
        0x00 => "Idle",
        0x01 => "Audio Playing",
        0x02 => "Phone Call Active",
        0x03 => "Lock Screen",
        0x05 => "Home Screen",
        0x07 => "Screen Off / Locked",
        0x09 => "Video Playback",
        0x0A => "Navigation Active",
        0x0B => "Using App",
        0x0D => "Focus Mode Active",
        0x11 => "Incoming Call",
        0x13 => "FaceTime Active",
        _ => $"Status 0x{code:X2}"
    };

    private static string DecodeDeviceModel(byte model) => model switch
    {
        // AirPods
        0x01 => "AirPods (1st Gen)",
        0x02 => "AirPods (1st Gen)",
        0x03 => "AirPods (2nd Gen)",
        0x04 => "AirPods (2nd Gen)",
        0x0A => "AirPods Max",
        0x0B => "AirPods Pro",
        0x0C => "AirPods Pro",
        0x0D => "AirPods (3rd Gen)",
        0x0E => "AirPods Pro (2nd Gen)",
        0x0F => "AirPods Pro (2nd Gen)",
        0x10 => "AirPods (3rd Gen)",
        0x12 => "AirPods Pro 2 (USB-C)",
        0x13 => "AirPods (4th Gen)",
        0x14 => "AirPods (4th Gen ANC)",
        
        // Beats
        0x05 => "Beats X",
        0x06 => "Beats Solo3",
        0x07 => "Beats Studio3",
        0x08 => "Beats Powerbeats3",
        0x09 => "Beats Powerbeats Pro",
        0x11 => "Beats Fit Pro",
        0x17 => "Beats Studio Buds+",
        
        // iPhones (limited detection)
        0x20 => "iPhone",
        0x21 => "iPhone",
        0x22 => "iPhone",
        
        // iPads
        0x30 => "iPad",
        0x31 => "iPad",
        
        // Macs
        0x40 => "MacBook",
        0x41 => "MacBook",
        
        // Apple Watch
        0x50 => "Apple Watch",
        0x51 => "Apple Watch",
        
        // Apple TV
        0x60 => "Apple TV",
        
        // HomePod
        0x70 => "HomePod",
        0x71 => "HomePod mini",
        
        // AirTag
        0x80 => "AirTag",
        
        _ => $"Unknown Device (0x{model:X2})"
    };
}

public class AppleContinuityData
{
    // Message types found in this advertisement
    public List<AppleMessageType> MessageTypes { get; } = new();

    // Device identification
    public string DeviceModel { get; set; } = "";
    public byte DeviceModelCode { get; set; }
    public string DeviceStatus { get; set; } = "";

    // Screen state
    public bool? IsScreenOn { get; set; }
    public bool? IsScreenLocked { get; set; }

    // Activity
    public ActivityLevel ActivityLevel { get; set; }
    public byte ActionCode { get; set; }
    public string ActionDescription { get; set; } = "";
    public byte ActivityType { get; set; }

    // Battery info (for AirPods, etc.)
    public int? BatteryLevel { get; set; }
    public bool? IsCharging { get; set; }
    public int? BatteryLeftPod { get; set; }
    public int? BatteryRightPod { get; set; }
    public int? BatteryCase { get; set; }
    public bool? IsLeftPodCharging { get; set; }
    public bool? IsRightPodCharging { get; set; }
    public bool? IsCaseCharging { get; set; }
    public bool? IsLidOpen { get; set; }

    // Pairing
    public bool? IsPaired { get; set; }
    public byte UtpFlags { get; set; }

    // Nearby Action
    public NearbyActionType NearbyActionType { get; set; }
    public bool HasAuthTag { get; set; }

    // Handoff
    public byte ClipboardVersion { get; set; }
    public ushort HandoffSequence { get; set; }

    // Siri
    public bool IsSiriActive { get; set; }
    public byte SiriPerceptionConfidence { get; set; }
    public byte SiriDeviceClass { get; set; }

    // AirDrop
    public bool IsAirDropActive { get; set; }
    public byte[]? AirDropHash { get; set; }

    // AirPlay
    public bool IsAirPlayActive { get; set; }
    public byte AirPlayFlags { get; set; }

    // AirPrint
    public bool IsAirPrintDevice { get; set; }

    // HomeKit
    public bool IsHomeKitDevice { get; set; }
    public byte HomeKitStatus { get; set; }
    public bool HomeKitPaired { get; set; }

    // Magic Switch
    public bool IsMagicSwitchActive { get; set; }
    public byte MagicSwitchConfidence { get; set; }
    public byte MagicSwitchDeviceIndex { get; set; }

    // Find My
    public bool IsFindMyDevice { get; set; }
    public byte FindMyStatus { get; set; }
    public bool FindMyMaintained { get; set; }

    // Misc
    public bool HasAdditionalData { get; set; }

    public string GetSummary()
    {
        var parts = new List<string>();

        if (!string.IsNullOrEmpty(DeviceModel) && !DeviceModel.StartsWith("Unknown"))
            parts.Add(DeviceModel);

        if (IsScreenOn.HasValue)
            parts.Add(IsScreenOn.Value ? "Screen ON" : "Screen OFF");

        if (!string.IsNullOrEmpty(ActionDescription) && ActionDescription != "Idle")
            parts.Add(ActionDescription);

        if (BatteryLevel.HasValue)
            parts.Add($"Battery: {BatteryLevel}%");

        if (BatteryLeftPod.HasValue && BatteryRightPod.HasValue)
            parts.Add($"L:{BatteryLeftPod * 10}% R:{BatteryRightPod * 10}%");

        if (BatteryCase.HasValue)
            parts.Add($"Case:{BatteryCase * 10}%");

        if (IsLidOpen.HasValue)
            parts.Add(IsLidOpen.Value ? "Lid Open" : "Lid Closed");

        if (IsSiriActive)
            parts.Add("Siri Active");

        if (IsAirDropActive)
            parts.Add("AirDrop");

        if (IsFindMyDevice)
            parts.Add("Find My");

        return parts.Count > 0 ? string.Join(" | ", parts) : "Apple Device";
    }
}

public enum AppleMessageType : byte
{
    AirPrint = 0x03,
    AirDrop = 0x05,
    HomeKit = 0x06,
    ProximityPairing = 0x07,
    HeySiri = 0x08,
    AirPlay = 0x09,
    MagicSwitch = 0x0B,
    Handoff = 0x0C,
    TetheringTarget = 0x0D,
    TetheringSource = 0x0E,
    NearbyAction = 0x0F,
    NearbyInfo = 0x10,
    FindMy = 0x12
}

public enum ActivityLevel
{
    ActivityUnknown = 0,
    ActivityIdle = 1,
    ActivityActive = 2,
    ActivityBusy = 3
}

public enum NearbyActionType : byte
{
    AppleTVSetup = 0x01,
    AppleTVPair = 0x04,
    AppleTVHomeKitSetup = 0x05,
    AppleTVKeyboard = 0x06,
    HomePodSetup = 0x07,
    SetupNewPhone = 0x08,
    TransferPhone = 0x09,
    SetupNewiPhone = 0x0A,
    TVProviderSignIn = 0x0B,
    WatchSetup = 0x0C,
    WiFiPassword = 0x0D,
    JoinHotspot = 0x0E
}
