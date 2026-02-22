using System.Collections.Concurrent;
using System.Runtime.InteropServices.WindowsRuntime;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.GenericAttributeProfile;

namespace BleScanner.Security;

public class FuzzingEngine
{
    private CancellationTokenSource? _cts;
    private FuzzState _state = FuzzState.Idle;
    private readonly object _stateLock = new();
    
    public event Action<FuzzResult>? OnFuzzResult;
    public event Action<string>? OnDeviceCrash;
    public event Action<string>? OnLog;
    public event Action<FuzzState>? OnStateChanged;
    public event Action<int, int>? OnProgress;

    public FuzzState State
    {
        get { lock (_stateLock) return _state; }
        private set { lock (_stateLock) { _state = value; OnStateChanged?.Invoke(value); } }
    }

    public FuzzSession? CurrentSession { get; private set; }

    #region Payload Generators

    public static IEnumerable<byte[]> GetOverflowPayloads(int maxLen = 1024)
    {
        int[] lengths = { 1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096 };
        
        foreach (var len in lengths.Where(l => l <= maxLen))
        {
            yield return Enumerable.Repeat((byte)'A', len).ToArray();
            yield return Enumerable.Repeat((byte)0xFF, len).ToArray();
            yield return Enumerable.Repeat((byte)0x00, len).ToArray();
        }

        for (int i = 1; i <= maxLen && i <= 256; i++)
        {
            yield return Enumerable.Repeat((byte)'A', i).ToArray();
        }

        yield return Enumerable.Range(0, Math.Min(256, maxLen)).Select(i => (byte)i).ToArray();
        yield return Enumerable.Range(0, Math.Min(256, maxLen)).Select(i => (byte)(255 - i)).ToArray();
    }

    public static IEnumerable<byte[]> GetFormatStringPayloads()
    {
        string[] formatStrings =
        {
            "%s",
            "%s%s%s%s%s",
            "%s%s%s%s%s%s%s%s%s%s",
            "%n",
            "%n%n%n%n%n",
            "%x",
            "%x%x%x%x%x%x%x%x%x%x",
            "%d",
            "%d%d%d%d%d",
            "%.16705u%2$hn",
            "%p%p%p%p%p",
            "AAAA%08x.%08x.%08x.%08x",
            "%s%p%x%d",
            "%99999999999s",
            "%08x" + string.Concat(Enumerable.Repeat("%08x.", 20)),
            "%%%s%%%s%%%s",
        };

        foreach (var fmt in formatStrings)
        {
            yield return System.Text.Encoding.UTF8.GetBytes(fmt);
        }
    }

    public static IEnumerable<byte[]> GetIntegerBoundaryPayloads()
    {
        yield return new byte[] { 0x00 };
        yield return new byte[] { 0x01 };
        yield return new byte[] { 0x7F };
        yield return new byte[] { 0x80 };
        yield return new byte[] { 0xFF };

        yield return new byte[] { 0xFF, 0x7F };
        yield return new byte[] { 0x00, 0x80 };
        yield return new byte[] { 0xFF, 0xFF };
        yield return new byte[] { 0x00, 0x00 };
        yield return new byte[] { 0x01, 0x00 };

        yield return new byte[] { 0xFF, 0xFF, 0xFF, 0x7F };
        yield return new byte[] { 0x00, 0x00, 0x00, 0x80 };
        yield return new byte[] { 0xFF, 0xFF, 0xFF, 0xFF };
        yield return new byte[] { 0x00, 0x00, 0x00, 0x00 };
        yield return new byte[] { 0x01, 0x00, 0x00, 0x00 };

        yield return new byte[] { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F };
        yield return new byte[] { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80 };
        yield return new byte[] { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };

        yield return new byte[] { 0xFE, 0xFF };
        yield return new byte[] { 0xFE, 0xFF, 0xFF, 0xFF };
    }

    public static IEnumerable<byte[]> GetNullBytePayloads()
    {
        yield return new byte[] { 0x00 };
        yield return new byte[] { 0x00, 0x00 };
        yield return new byte[] { 0x00, 0x00, 0x00, 0x00 };
        yield return Enumerable.Repeat((byte)0x00, 16).ToArray();
        yield return Enumerable.Repeat((byte)0x00, 64).ToArray();

        yield return System.Text.Encoding.UTF8.GetBytes("test\0garbage");
        yield return System.Text.Encoding.UTF8.GetBytes("\0test");
        yield return System.Text.Encoding.UTF8.GetBytes("test\0\0\0");

        var mixed = new byte[32];
        for (int i = 0; i < 32; i += 2) mixed[i] = 0x00;
        for (int i = 1; i < 32; i += 2) mixed[i] = 0x41;
        yield return mixed;
    }

    public static IEnumerable<byte[]> GetUnicodePayloads()
    {
        string[] unicodeStrings =
        {
            "\uFFFE",
            "\uFFFF",
            "\u0000",
            "\u202E",
            "\u0000\u0000\u0000\u0000",
            "A\u0000B\u0000C\u0000",
            "\uD800",
            "\uDFFF",
            "\uD800\uDC00",
            string.Concat(Enumerable.Repeat("\u0041", 100)),
            "ＡＢＣＤＥＦ",
            "\u0001\u0002\u0003\u0004",
            "\u001B[31mRED\u001B[0m",
        };

        foreach (var str in unicodeStrings)
        {
            yield return System.Text.Encoding.UTF8.GetBytes(str);
            yield return System.Text.Encoding.Unicode.GetBytes(str);
        }
    }

    public static IEnumerable<byte[]> GetBitFlipPayloads(byte[] originalData)
    {
        if (originalData.Length == 0)
        {
            yield return new byte[] { 0xFF };
            yield break;
        }

        for (int byteIndex = 0; byteIndex < originalData.Length; byteIndex++)
        {
            for (int bitIndex = 0; bitIndex < 8; bitIndex++)
            {
                var modified = (byte[])originalData.Clone();
                modified[byteIndex] ^= (byte)(1 << bitIndex);
                yield return modified;
            }
        }

        for (int i = 0; i < originalData.Length; i++)
        {
            var modified = (byte[])originalData.Clone();
            modified[i] = (byte)(modified[i] ^ 0xFF);
            yield return modified;
        }
    }

    public static IEnumerable<byte[]> GetPayloads(FuzzPayloadType type, int maxLen = 512, byte[]? customData = null)
    {
        return type switch
        {
            FuzzPayloadType.BufferOverflow => GetOverflowPayloads(maxLen),
            FuzzPayloadType.FormatString => GetFormatStringPayloads(),
            FuzzPayloadType.IntegerBounds => GetIntegerBoundaryPayloads(),
            FuzzPayloadType.NullBytes => GetNullBytePayloads(),
            FuzzPayloadType.Unicode => GetUnicodePayloads(),
            FuzzPayloadType.BitFlip => GetBitFlipPayloads(customData ?? Array.Empty<byte>()),
            FuzzPayloadType.Custom when customData != null => new[] { customData },
            _ => GetOverflowPayloads(maxLen)
        };
    }

    #endregion

    #region Fuzzing Operations

    public async Task StartFuzzing(
        BluetoothLEDevice device,
        GattCharacteristic target,
        FuzzConfig config,
        CancellationToken externalCt = default)
    {
        if (State == FuzzState.Running)
        {
            OnLog?.Invoke("Fuzzing already in progress");
            return;
        }

        _cts = CancellationTokenSource.CreateLinkedTokenSource(externalCt);
        var ct = _cts.Token;

        CurrentSession = new FuzzSession
        {
            DeviceAddress = device.BluetoothAddress.ToString("X12"),
            DeviceName = device.Name,
            TargetCharacteristicUuid = target.Uuid.ToString(),
            TargetServiceUuid = target.Service?.Uuid.ToString() ?? "",
            Config = config,
            StartTime = DateTime.UtcNow
        };

        State = FuzzState.Running;
        OnLog?.Invoke($"Starting fuzz session on {target.Uuid}");

        var payloads = GetPayloads(config.PayloadType, config.MaxPayloadLength, config.CustomPayload).ToList();
        var totalPayloads = Math.Min(payloads.Count, config.MaxIterations);

        int iteration = 0;
        bool deviceConnected = true;

        foreach (var payload in payloads.Take(config.MaxIterations))
        {
            if (ct.IsCancellationRequested) break;

            while (State == FuzzState.Paused && !ct.IsCancellationRequested)
            {
                await Task.Delay(100, ct);
            }

            if (ct.IsCancellationRequested) break;

            iteration++;
            OnProgress?.Invoke(iteration, totalPayloads);

            var result = new FuzzResult
            {
                Iteration = iteration,
                Payload = payload,
                Timestamp = DateTime.UtcNow
            };

            try
            {
                var writeStart = DateTime.UtcNow;

                var writer = new Windows.Storage.Streams.DataWriter();
                writer.WriteBytes(payload);
                var buffer = writer.DetachBuffer();

                GattWriteOption writeOption = target.CharacteristicProperties.HasFlag(GattCharacteristicProperties.Write)
                    ? GattWriteOption.WriteWithResponse
                    : GattWriteOption.WriteWithoutResponse;

                var writeResult = await target.WriteValueAsync(buffer, writeOption);

                result.ResponseTime = DateTime.UtcNow - writeStart;
                result.Success = writeResult == GattCommunicationStatus.Success;
                result.Status = writeResult.ToString();

                if (target.CharacteristicProperties.HasFlag(GattCharacteristicProperties.Read))
                {
                    try
                    {
                        var readResult = await target.ReadValueAsync(BluetoothCacheMode.Uncached);
                        if (readResult.Status == GattCommunicationStatus.Success)
                        {
                            result.Response = readResult.Value.ToArray();
                        }
                    }
                    catch { }
                }

                if (!result.Success)
                {
                    OnLog?.Invoke($"[{iteration}] Write failed: {writeResult}");
                }
            }
            catch (Exception ex) when (ex.HResult == unchecked((int)0x800710DD) || 
                                       ex.Message.Contains("disconnect", StringComparison.OrdinalIgnoreCase))
            {
                result.Success = false;
                result.CausedDisconnect = true;
                result.Status = "Device Disconnected";
                CurrentSession.DisconnectCount++;

                OnLog?.Invoke($"[{iteration}] DISCONNECT detected after payload: {result.PayloadHex}");
                OnDeviceCrash?.Invoke($"Device disconnected at iteration {iteration}");

                deviceConnected = false;

                if (config.AutoReconnect)
                {
                    OnLog?.Invoke("Attempting reconnection...");
                    var reconnected = await TryReconnect(device, ct);
                    if (reconnected)
                    {
                        OnLog?.Invoke("Reconnected successfully");
                        deviceConnected = true;
                    }
                    else
                    {
                        OnLog?.Invoke("Reconnection failed, stopping fuzzing");
                        break;
                    }
                }
                else
                {
                    break;
                }
            }
            catch (Exception ex)
            {
                result.Success = false;
                result.Status = $"Error: {ex.Message}";
                OnLog?.Invoke($"[{iteration}] Error: {ex.Message}");
            }

            CurrentSession.Results.Add(result);
            OnFuzzResult?.Invoke(result);

            if (deviceConnected && config.DelayBetweenWritesMs > 0)
            {
                await Task.Delay(config.DelayBetweenWritesMs, ct);
            }
        }

        CurrentSession.EndTime = DateTime.UtcNow;
        State = FuzzState.Completed;
        OnLog?.Invoke($"Fuzzing completed: {iteration} iterations, {CurrentSession.DisconnectCount} disconnects");
    }

    private async Task<bool> TryReconnect(BluetoothLEDevice device, CancellationToken ct)
    {
        for (int attempt = 0; attempt < 3; attempt++)
        {
            if (ct.IsCancellationRequested) return false;

            try
            {
                await Task.Delay(1000 * (attempt + 1), ct);

                var newDevice = await BluetoothLEDevice.FromBluetoothAddressAsync(device.BluetoothAddress);
                if (newDevice != null)
                {
                    var servicesResult = await newDevice.GetGattServicesAsync(BluetoothCacheMode.Uncached);
                    if (servicesResult.Status == GattCommunicationStatus.Success)
                    {
                        return true;
                    }
                }
            }
            catch
            {
            }
        }

        return false;
    }

    public void Pause()
    {
        if (State == FuzzState.Running)
        {
            State = FuzzState.Paused;
            OnLog?.Invoke("Fuzzing paused");
        }
    }

    public void Resume()
    {
        if (State == FuzzState.Paused)
        {
            State = FuzzState.Running;
            OnLog?.Invoke("Fuzzing resumed");
        }
    }

    public void Stop()
    {
        _cts?.Cancel();
        State = FuzzState.Idle;
        OnLog?.Invoke("Fuzzing stopped");
    }

    #endregion
}
