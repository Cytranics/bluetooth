using System.ComponentModel;
using System.Runtime.CompilerServices;
using Windows.Devices.Bluetooth.GenericAttributeProfile;

namespace BleScanner.Security;

#region Enums

public enum FuzzPayloadType
{
    BufferOverflow,
    FormatString,
    IntegerBounds,
    NullBytes,
    Unicode,
    BitFlip,
    Custom
}

public enum FuzzState
{
    Idle,
    Running,
    Paused,
    Completed,
    Crashed
}

public enum EnumerationMode
{
    Quick,
    Full,
    CustomRange
}

public enum MutationType
{
    BitFlip,
    ByteFlip,
    Increment,
    Decrement,
    Randomize,
    Truncate,
    Extend
}

public enum PacketDirection
{
    Received,
    Sent
}

public enum PairingMode
{
    Unknown,
    None,
    JustWorks,
    Passkey,
    OutOfBand,
    NumericComparison
}

public enum VulnerabilitySeverity
{
    Info,
    Low,
    Medium,
    High,
    Critical
}

public enum SecurityCheckResult
{
    Unknown,
    Secure,
    Warning,
    Vulnerable
}

#endregion

#region Fuzzing Models

public class FuzzConfig
{
    public FuzzPayloadType PayloadType { get; set; } = FuzzPayloadType.BufferOverflow;
    public int DelayBetweenWritesMs { get; set; } = 100;
    public int MaxIterations { get; set; } = 100;
    public bool AutoReconnect { get; set; } = true;
    public int TimeoutMs { get; set; } = 5000;
    public byte[]? CustomPayload { get; set; }
    public int MaxPayloadLength { get; set; } = 512;
}

public class FuzzResult : INotifyPropertyChanged
{
    private int _iteration;
    private byte[] _payload = Array.Empty<byte>();
    private byte[]? _response;
    private bool _success;
    private string _status = string.Empty;
    private DateTime _timestamp;
    private bool _causedDisconnect;
    private TimeSpan _responseTime;

    public int Iteration
    {
        get => _iteration;
        set { _iteration = value; OnPropertyChanged(); }
    }

    public byte[] Payload
    {
        get => _payload;
        set { _payload = value; OnPropertyChanged(); OnPropertyChanged(nameof(PayloadHex)); }
    }

    public string PayloadHex => BitConverter.ToString(_payload).Replace("-", " ");

    public byte[]? Response
    {
        get => _response;
        set { _response = value; OnPropertyChanged(); OnPropertyChanged(nameof(ResponseHex)); }
    }

    public string ResponseHex => _response != null ? BitConverter.ToString(_response).Replace("-", " ") : "(none)";

    public bool Success
    {
        get => _success;
        set { _success = value; OnPropertyChanged(); }
    }

    public string Status
    {
        get => _status;
        set { _status = value; OnPropertyChanged(); }
    }

    public DateTime Timestamp
    {
        get => _timestamp;
        set { _timestamp = value; OnPropertyChanged(); }
    }

    public bool CausedDisconnect
    {
        get => _causedDisconnect;
        set { _causedDisconnect = value; OnPropertyChanged(); }
    }

    public TimeSpan ResponseTime
    {
        get => _responseTime;
        set { _responseTime = value; OnPropertyChanged(); }
    }

    public event PropertyChangedEventHandler? PropertyChanged;
    protected void OnPropertyChanged([CallerMemberName] string? name = null)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}

public class FuzzSession
{
    public string SessionId { get; set; } = Guid.NewGuid().ToString();
    public string DeviceAddress { get; set; } = string.Empty;
    public string DeviceName { get; set; } = string.Empty;
    public string TargetCharacteristicUuid { get; set; } = string.Empty;
    public string TargetServiceUuid { get; set; } = string.Empty;
    public FuzzConfig Config { get; set; } = new();
    public DateTime StartTime { get; set; }
    public DateTime? EndTime { get; set; }
    public List<FuzzResult> Results { get; set; } = new();
    public int CrashCount { get; set; }
    public int DisconnectCount { get; set; }
}

#endregion

#region Enumeration Models

public class HiddenCharacteristic : INotifyPropertyChanged
{
    private ushort _handle;
    private Guid _uuid;
    private string _properties = string.Empty;
    private byte[]? _value;
    private bool _isHidden;
    private bool _canRead;
    private bool _canWrite;
    private string _status = string.Empty;

    public ushort Handle
    {
        get => _handle;
        set { _handle = value; OnPropertyChanged(); OnPropertyChanged(nameof(HandleHex)); }
    }

    public string HandleHex => $"0x{_handle:X4}";

    public Guid Uuid
    {
        get => _uuid;
        set { _uuid = value; OnPropertyChanged(); OnPropertyChanged(nameof(UuidString)); }
    }

    public string UuidString => _uuid.ToString().ToUpperInvariant();

    public string Properties
    {
        get => _properties;
        set { _properties = value; OnPropertyChanged(); }
    }

    public byte[]? Value
    {
        get => _value;
        set { _value = value; OnPropertyChanged(); OnPropertyChanged(nameof(ValueHex)); OnPropertyChanged(nameof(ValuePreview)); }
    }

    public string ValueHex => _value != null ? BitConverter.ToString(_value).Replace("-", " ") : "(not read)";

    public string ValuePreview
    {
        get
        {
            if (_value == null || _value.Length == 0) return "(empty)";
            if (_value.All(b => b >= 32 && b < 127))
                return System.Text.Encoding.ASCII.GetString(_value);
            return ValueHex.Length > 30 ? ValueHex[..30] + "..." : ValueHex;
        }
    }

    public bool IsHidden
    {
        get => _isHidden;
        set { _isHidden = value; OnPropertyChanged(); }
    }

    public bool CanRead
    {
        get => _canRead;
        set { _canRead = value; OnPropertyChanged(); }
    }

    public bool CanWrite
    {
        get => _canWrite;
        set { _canWrite = value; OnPropertyChanged(); }
    }

    public string Status
    {
        get => _status;
        set { _status = value; OnPropertyChanged(); }
    }

    public event PropertyChangedEventHandler? PropertyChanged;
    protected void OnPropertyChanged([CallerMemberName] string? name = null)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}

public class EnumerationConfig
{
    public EnumerationMode Mode { get; set; } = EnumerationMode.Quick;
    public ushort StartHandle { get; set; } = 0x0001;
    public ushort EndHandle { get; set; } = 0x00FF;
    public int DelayBetweenReadsMs { get; set; } = 50;
    public bool SkipKnownHandles { get; set; } = true;
    public HashSet<ushort> KnownHandles { get; set; } = new();
}

#endregion

#region Replay Models

public class CapturedPacket : INotifyPropertyChanged
{
    private DateTime _timestamp;
    private string _characteristicUuid = string.Empty;
    private string _characteristicName = string.Empty;
    private PacketDirection _direction;
    private byte[] _data = Array.Empty<byte>();
    private bool _isSelected;

    public DateTime Timestamp
    {
        get => _timestamp;
        set { _timestamp = value; OnPropertyChanged(); }
    }

    public string CharacteristicUuid
    {
        get => _characteristicUuid;
        set { _characteristicUuid = value; OnPropertyChanged(); }
    }

    public string CharacteristicName
    {
        get => _characteristicName;
        set { _characteristicName = value; OnPropertyChanged(); }
    }

    public PacketDirection Direction
    {
        get => _direction;
        set { _direction = value; OnPropertyChanged(); OnPropertyChanged(nameof(DirectionText)); }
    }

    public string DirectionText => _direction == PacketDirection.Received ? "RX" : "TX";

    public byte[] Data
    {
        get => _data;
        set { _data = value; OnPropertyChanged(); OnPropertyChanged(nameof(DataHex)); }
    }

    public string DataHex => BitConverter.ToString(_data).Replace("-", " ");

    public bool IsSelected
    {
        get => _isSelected;
        set { _isSelected = value; OnPropertyChanged(); }
    }

    public event PropertyChangedEventHandler? PropertyChanged;
    protected void OnPropertyChanged([CallerMemberName] string? name = null)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}

public class ReplaySession
{
    public string SessionId { get; set; } = Guid.NewGuid().ToString();
    public string SourceDeviceAddress { get; set; } = string.Empty;
    public string SourceDeviceName { get; set; } = string.Empty;
    public DateTime CaptureStartTime { get; set; }
    public DateTime CaptureEndTime { get; set; }
    public List<CapturedPacket> Packets { get; set; } = new();
    public Dictionary<string, string> CharacteristicMap { get; set; } = new();
}

public class ReplayConfig
{
    public double SpeedMultiplier { get; set; } = 1.0;
    public bool ReplayToSameDevice { get; set; } = true;
    public string? TargetDeviceAddress { get; set; }
    public bool StopOnError { get; set; } = false;
    public int TimeoutMs { get; set; } = 5000;
}

#endregion

#region Security Analysis Models

public class SecurityFlag
{
    public string Name { get; set; } = string.Empty;
    public string Value { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public SecurityCheckResult Status { get; set; } = SecurityCheckResult.Unknown;
}

public class SecurityAnalysisResult : INotifyPropertyChanged
{
    private PairingMode _pairingMode = PairingMode.Unknown;
    private bool _isEncrypted;
    private bool _isMitmProtected;
    private bool _usesSecureConnections;
    private bool _isBonded;
    private int _encryptionKeySize;
    private bool _analysisComplete;

    public PairingMode PairingMode
    {
        get => _pairingMode;
        set { _pairingMode = value; OnPropertyChanged(); OnPropertyChanged(nameof(PairingModeText)); OnPropertyChanged(nameof(PairingModeStatus)); }
    }

    public string PairingModeText => _pairingMode switch
    {
        PairingMode.None => "No Pairing",
        PairingMode.JustWorks => "Just Works",
        PairingMode.Passkey => "Passkey Entry",
        PairingMode.OutOfBand => "Out of Band",
        PairingMode.NumericComparison => "Numeric Comparison",
        _ => "Unknown"
    };

    public SecurityCheckResult PairingModeStatus => _pairingMode switch
    {
        PairingMode.None => SecurityCheckResult.Vulnerable,
        PairingMode.JustWorks => SecurityCheckResult.Warning,
        PairingMode.Passkey or PairingMode.OutOfBand or PairingMode.NumericComparison => SecurityCheckResult.Secure,
        _ => SecurityCheckResult.Unknown
    };

    public bool IsEncrypted
    {
        get => _isEncrypted;
        set { _isEncrypted = value; OnPropertyChanged(); OnPropertyChanged(nameof(EncryptionStatus)); }
    }

    public SecurityCheckResult EncryptionStatus => _isEncrypted ? SecurityCheckResult.Secure : SecurityCheckResult.Vulnerable;

    public bool IsMitmProtected
    {
        get => _isMitmProtected;
        set { _isMitmProtected = value; OnPropertyChanged(); OnPropertyChanged(nameof(MitmStatus)); }
    }

    public SecurityCheckResult MitmStatus => _isMitmProtected ? SecurityCheckResult.Secure : SecurityCheckResult.Vulnerable;

    public bool UsesSecureConnections
    {
        get => _usesSecureConnections;
        set { _usesSecureConnections = value; OnPropertyChanged(); OnPropertyChanged(nameof(SecureConnectionsStatus)); }
    }

    public SecurityCheckResult SecureConnectionsStatus => _usesSecureConnections ? SecurityCheckResult.Secure : SecurityCheckResult.Warning;

    public bool IsBonded
    {
        get => _isBonded;
        set { _isBonded = value; OnPropertyChanged(); }
    }

    public int EncryptionKeySize
    {
        get => _encryptionKeySize;
        set { _encryptionKeySize = value; OnPropertyChanged(); OnPropertyChanged(nameof(KeySizeStatus)); }
    }

    public SecurityCheckResult KeySizeStatus => _encryptionKeySize switch
    {
        >= 16 => SecurityCheckResult.Secure,
        > 0 => SecurityCheckResult.Vulnerable,
        _ => SecurityCheckResult.Unknown
    };

    public bool AnalysisComplete
    {
        get => _analysisComplete;
        set { _analysisComplete = value; OnPropertyChanged(); }
    }

    public List<SecurityFlag> RawFlags { get; set; } = new();
    public List<string> Vulnerabilities { get; set; } = new();

    public int VulnerabilityCount => Vulnerabilities.Count;

    public event PropertyChangedEventHandler? PropertyChanged;
    protected void OnPropertyChanged([CallerMemberName] string? name = null)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}

#endregion

#region Vulnerability Scanner Models

public class VulnerabilityInfo : INotifyPropertyChanged
{
    private string _cveId = string.Empty;
    private string _name = string.Empty;
    private VulnerabilitySeverity _severity;
    private string _description = string.Empty;
    private string _detectionMethod = string.Empty;
    private string _remediation = string.Empty;
    private bool _isVulnerable;
    private string _details = string.Empty;

    public string CveId
    {
        get => _cveId;
        set { _cveId = value; OnPropertyChanged(); }
    }

    public string Name
    {
        get => _name;
        set { _name = value; OnPropertyChanged(); }
    }

    public VulnerabilitySeverity Severity
    {
        get => _severity;
        set { _severity = value; OnPropertyChanged(); OnPropertyChanged(nameof(SeverityText)); OnPropertyChanged(nameof(SeverityColor)); }
    }

    public string SeverityText => _severity.ToString();

    public string SeverityColor => _severity switch
    {
        VulnerabilitySeverity.Critical => "#EF4444",
        VulnerabilitySeverity.High => "#F97316",
        VulnerabilitySeverity.Medium => "#F59E0B",
        VulnerabilitySeverity.Low => "#22C55E",
        _ => "#64748B"
    };

    public string Description
    {
        get => _description;
        set { _description = value; OnPropertyChanged(); }
    }

    public string DetectionMethod
    {
        get => _detectionMethod;
        set { _detectionMethod = value; OnPropertyChanged(); }
    }

    public string Remediation
    {
        get => _remediation;
        set { _remediation = value; OnPropertyChanged(); }
    }

    public bool IsVulnerable
    {
        get => _isVulnerable;
        set { _isVulnerable = value; OnPropertyChanged(); }
    }

    public string Details
    {
        get => _details;
        set { _details = value; OnPropertyChanged(); }
    }

    public string NvdUrl => !string.IsNullOrEmpty(_cveId) ? $"https://nvd.nist.gov/vuln/detail/{_cveId}" : string.Empty;

    public event PropertyChangedEventHandler? PropertyChanged;
    protected void OnPropertyChanged([CallerMemberName] string? name = null)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}

public class VulnerabilityScanResult
{
    public string DeviceAddress { get; set; } = string.Empty;
    public string DeviceName { get; set; } = string.Empty;
    public DateTime ScanTime { get; set; }
    public TimeSpan ScanDuration { get; set; }
    public List<VulnerabilityInfo> Findings { get; set; } = new();
    public SecurityAnalysisResult? SecurityAnalysis { get; set; }

    public int CriticalCount => Findings.Count(f => f.IsVulnerable && f.Severity == VulnerabilitySeverity.Critical);
    public int HighCount => Findings.Count(f => f.IsVulnerable && f.Severity == VulnerabilitySeverity.High);
    public int MediumCount => Findings.Count(f => f.IsVulnerable && f.Severity == VulnerabilitySeverity.Medium);
    public int LowCount => Findings.Count(f => f.IsVulnerable && f.Severity == VulnerabilitySeverity.Low);
    public int TotalVulnerable => Findings.Count(f => f.IsVulnerable);

    public string SummaryText => $"{CriticalCount} Critical, {HighCount} High, {MediumCount} Medium, {LowCount} Low";
}

#endregion

#region GATT Helper Models

public class GattTargetCharacteristic
{
    public GattCharacteristic? Characteristic { get; set; }
    public string ServiceName { get; set; } = string.Empty;
    public string ServiceUuid { get; set; } = string.Empty;
    public string CharacteristicName { get; set; } = string.Empty;
    public string CharacteristicUuid { get; set; } = string.Empty;
    public bool CanRead { get; set; }
    public bool CanWrite { get; set; }
    public bool CanNotify { get; set; }

    public string DisplayName => $"{ServiceName} > {CharacteristicName}";

    public override string ToString() => DisplayName;
}

#endregion
