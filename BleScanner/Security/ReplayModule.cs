using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.Runtime.InteropServices.WindowsRuntime;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.GenericAttributeProfile;

namespace BleScanner.Security;

public class ReplayModule
{
    private CancellationTokenSource? _captureCts;
    private CancellationTokenSource? _replayCts;
    private bool _isCapturing;
    private bool _isReplaying;
    private readonly object _lock = new();
    private readonly Dictionary<GattCharacteristic, TypedEventHandler<GattCharacteristic, GattValueChangedEventArgs>> _notifyHandlers = new();

    public event Action<CapturedPacket>? OnPacketCaptured;
    public event Action<CapturedPacket>? OnPacketReplayed;
    public event Action<string>? OnLog;
    public event Action<int, int>? OnReplayProgress;
    public event Action? OnCaptureStarted;
    public event Action? OnCaptureStopped;
    public event Action? OnReplayCompleted;

    public bool IsCapturing
    {
        get { lock (_lock) return _isCapturing; }
        private set { lock (_lock) _isCapturing = value; }
    }

    public bool IsReplaying
    {
        get { lock (_lock) return _isReplaying; }
        private set { lock (_lock) _isReplaying = value; }
    }

    public ReplaySession CurrentSession { get; private set; } = new();
    public ObservableCollection<CapturedPacket> CapturedPackets { get; } = new();

    #region Capture Operations

    public async Task StartCapture(
        BluetoothLEDevice device,
        List<GattCharacteristic> targets,
        CancellationToken externalCt = default)
    {
        if (IsCapturing)
        {
            OnLog?.Invoke("Capture already in progress");
            return;
        }

        _captureCts = CancellationTokenSource.CreateLinkedTokenSource(externalCt);
        IsCapturing = true;

        CurrentSession = new ReplaySession
        {
            SourceDeviceAddress = device.BluetoothAddress.ToString("X12"),
            SourceDeviceName = device.Name ?? "Unknown",
            CaptureStartTime = DateTime.UtcNow
        };

        CapturedPackets.Clear();

        OnLog?.Invoke($"Starting capture on {targets.Count} characteristics");

        foreach (var characteristic in targets)
        {
            try
            {
                var uuid = characteristic.Uuid.ToString();
                CurrentSession.CharacteristicMap[uuid] = GetCharacteristicName(characteristic);

                if (characteristic.CharacteristicProperties.HasFlag(GattCharacteristicProperties.Notify) ||
                    characteristic.CharacteristicProperties.HasFlag(GattCharacteristicProperties.Indicate))
                {
                    var cccdResult = await characteristic.WriteClientCharacteristicConfigurationDescriptorAsync(
                        GattClientCharacteristicConfigurationDescriptorValue.Notify);

                    if (cccdResult == GattCommunicationStatus.Success)
                    {
                        TypedEventHandler<GattCharacteristic, GattValueChangedEventArgs> handler = (sender, args) =>
                        {
                            var packet = new CapturedPacket
                            {
                                Timestamp = DateTime.UtcNow,
                                CharacteristicUuid = sender.Uuid.ToString(),
                                CharacteristicName = GetCharacteristicName(sender),
                                Direction = PacketDirection.Received,
                                Data = args.CharacteristicValue.ToArray()
                            };

                            CapturedPackets.Add(packet);
                            CurrentSession.Packets.Add(packet);
                            OnPacketCaptured?.Invoke(packet);
                            OnLog?.Invoke($"[RX] {packet.CharacteristicName}: {packet.DataHex}");
                        };

                        characteristic.ValueChanged += handler;
                        _notifyHandlers[characteristic] = handler;

                        OnLog?.Invoke($"Subscribed to notifications: {GetCharacteristicName(characteristic)}");
                    }
                    else
                    {
                        OnLog?.Invoke($"Failed to subscribe to {GetCharacteristicName(characteristic)}: {cccdResult}");
                    }
                }
            }
            catch (Exception ex)
            {
                OnLog?.Invoke($"Error setting up capture for {characteristic.Uuid}: {ex.Message}");
            }
        }

        OnCaptureStarted?.Invoke();
        OnLog?.Invoke("Capture started - listening for packets");
    }

    public void StopCapture()
    {
        if (!IsCapturing) return;

        foreach (var kvp in _notifyHandlers)
        {
            try
            {
                kvp.Key.ValueChanged -= kvp.Value;
                
                _ = kvp.Key.WriteClientCharacteristicConfigurationDescriptorAsync(
                    GattClientCharacteristicConfigurationDescriptorValue.None);
            }
            catch { }
        }

        _notifyHandlers.Clear();
        _captureCts?.Cancel();
        IsCapturing = false;

        CurrentSession.CaptureEndTime = DateTime.UtcNow;

        OnCaptureStopped?.Invoke();
        OnLog?.Invoke($"Capture stopped - {CapturedPackets.Count} packets captured");
    }

    public void CaptureWrite(GattCharacteristic characteristic, byte[] data)
    {
        if (!IsCapturing) return;

        var packet = new CapturedPacket
        {
            Timestamp = DateTime.UtcNow,
            CharacteristicUuid = characteristic.Uuid.ToString(),
            CharacteristicName = GetCharacteristicName(characteristic),
            Direction = PacketDirection.Sent,
            Data = data
        };

        CapturedPackets.Add(packet);
        CurrentSession.Packets.Add(packet);
        OnPacketCaptured?.Invoke(packet);
        OnLog?.Invoke($"[TX] {packet.CharacteristicName}: {packet.DataHex}");
    }

    #endregion

    #region Replay Operations

    public async Task ReplayToDevice(
        BluetoothLEDevice targetDevice,
        ReplaySession session,
        ReplayConfig config,
        CancellationToken externalCt = default)
    {
        if (IsReplaying)
        {
            OnLog?.Invoke("Replay already in progress");
            return;
        }

        _replayCts = CancellationTokenSource.CreateLinkedTokenSource(externalCt);
        var ct = _replayCts.Token;
        IsReplaying = true;

        OnLog?.Invoke($"Starting replay of {session.Packets.Count} packets to {targetDevice.Name}");

        var servicesResult = await targetDevice.GetGattServicesAsync(BluetoothCacheMode.Uncached);
        if (servicesResult.Status != GattCommunicationStatus.Success)
        {
            OnLog?.Invoke("Failed to connect to target device");
            IsReplaying = false;
            return;
        }

        var characteristicMap = new Dictionary<string, GattCharacteristic>();
        foreach (var service in servicesResult.Services)
        {
            var charsResult = await service.GetCharacteristicsAsync(BluetoothCacheMode.Uncached);
            if (charsResult.Status == GattCommunicationStatus.Success)
            {
                foreach (var c in charsResult.Characteristics)
                {
                    characteristicMap[c.Uuid.ToString().ToLowerInvariant()] = c;
                }
            }
        }

        var txPackets = session.Packets.Where(p => p.Direction == PacketDirection.Sent).ToList();
        int replayedCount = 0;

        DateTime? lastPacketTime = null;

        for (int i = 0; i < txPackets.Count && !ct.IsCancellationRequested; i++)
        {
            var packet = txPackets[i];
            OnReplayProgress?.Invoke(i + 1, txPackets.Count);

            if (lastPacketTime.HasValue && config.SpeedMultiplier > 0)
            {
                var timeDiff = packet.Timestamp - lastPacketTime.Value;
                var adjustedDelay = TimeSpan.FromMilliseconds(timeDiff.TotalMilliseconds / config.SpeedMultiplier);

                if (adjustedDelay.TotalMilliseconds > 0 && adjustedDelay.TotalMilliseconds < 30000)
                {
                    await Task.Delay(adjustedDelay, ct);
                }
            }

            lastPacketTime = packet.Timestamp;

            var charUuid = packet.CharacteristicUuid.ToLowerInvariant();
            if (!characteristicMap.TryGetValue(charUuid, out var characteristic))
            {
                OnLog?.Invoke($"Characteristic not found on target: {packet.CharacteristicUuid}");
                if (config.StopOnError)
                {
                    break;
                }
                continue;
            }

            try
            {
                var writer = new Windows.Storage.Streams.DataWriter();
                writer.WriteBytes(packet.Data);
                var buffer = writer.DetachBuffer();

                var writeOption = characteristic.CharacteristicProperties.HasFlag(GattCharacteristicProperties.Write)
                    ? GattWriteOption.WriteWithResponse
                    : GattWriteOption.WriteWithoutResponse;

                var result = await characteristic.WriteValueAsync(buffer, writeOption);

                if (result == GattCommunicationStatus.Success)
                {
                    replayedCount++;
                    OnPacketReplayed?.Invoke(packet);
                    OnLog?.Invoke($"[REPLAY] {packet.CharacteristicName}: {packet.DataHex}");
                }
                else
                {
                    OnLog?.Invoke($"[REPLAY FAILED] {packet.CharacteristicName}: {result}");
                    if (config.StopOnError)
                    {
                        break;
                    }
                }
            }
            catch (Exception ex)
            {
                OnLog?.Invoke($"[REPLAY ERROR] {packet.CharacteristicName}: {ex.Message}");
                if (config.StopOnError)
                {
                    break;
                }
            }
        }

        IsReplaying = false;
        OnReplayCompleted?.Invoke();
        OnLog?.Invoke($"Replay completed: {replayedCount}/{txPackets.Count} packets sent");
    }

    public async Task ReplaySelectedPackets(
        BluetoothLEDevice targetDevice,
        IEnumerable<CapturedPacket> packets,
        ReplayConfig config,
        CancellationToken ct = default)
    {
        var session = new ReplaySession
        {
            Packets = packets.ToList()
        };

        await ReplayToDevice(targetDevice, session, config, ct);
    }

    public void StopReplay()
    {
        _replayCts?.Cancel();
        IsReplaying = false;
        OnLog?.Invoke("Replay stopped");
    }

    #endregion

    #region Packet Mutation

    public static byte[] MutatePacket(byte[] original, MutationType type, int position = 0)
    {
        if (original.Length == 0)
        {
            return type == MutationType.Extend ? new byte[] { 0x00 } : Array.Empty<byte>();
        }

        var modified = (byte[])original.Clone();
        position = Math.Max(0, Math.Min(position, original.Length - 1));

        switch (type)
        {
            case MutationType.BitFlip:
                var bitIndex = new Random().Next(8);
                modified[position] ^= (byte)(1 << bitIndex);
                break;

            case MutationType.ByteFlip:
                modified[position] ^= 0xFF;
                break;

            case MutationType.Increment:
                modified[position] = (byte)((modified[position] + 1) & 0xFF);
                break;

            case MutationType.Decrement:
                modified[position] = (byte)((modified[position] - 1) & 0xFF);
                break;

            case MutationType.Randomize:
                var rng = new Random();
                for (int i = 0; i < modified.Length; i++)
                {
                    modified[i] = (byte)rng.Next(256);
                }
                break;

            case MutationType.Truncate:
                if (position > 0)
                {
                    modified = modified.Take(position).ToArray();
                }
                break;

            case MutationType.Extend:
                var extended = new byte[original.Length + 8];
                Array.Copy(original, extended, original.Length);
                modified = extended;
                break;
        }

        return modified;
    }

    public static byte[] FlipBit(byte[] data, int bytePosition, int bitPosition)
    {
        if (data.Length == 0 || bytePosition >= data.Length) return data;

        var modified = (byte[])data.Clone();
        bitPosition = Math.Max(0, Math.Min(7, bitPosition));
        modified[bytePosition] ^= (byte)(1 << bitPosition);
        return modified;
    }

    public static byte[] IncrementByte(byte[] data, int position)
    {
        if (data.Length == 0 || position >= data.Length) return data;

        var modified = (byte[])data.Clone();
        modified[position]++;
        return modified;
    }

    public static byte[] DecrementByte(byte[] data, int position)
    {
        if (data.Length == 0 || position >= data.Length) return data;

        var modified = (byte[])data.Clone();
        modified[position]--;
        return modified;
    }

    #endregion

    #region Helpers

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
                return $"BT SIG 0x{uuidStr[4..8]}";
            }

            return uuidStr[..8];
        }
        catch
        {
            return characteristic.Uuid.ToString()[..8];
        }
    }

    public void ClearCapture()
    {
        CapturedPackets.Clear();
        CurrentSession = new ReplaySession();
        OnLog?.Invoke("Capture cleared");
    }

    #endregion
}
