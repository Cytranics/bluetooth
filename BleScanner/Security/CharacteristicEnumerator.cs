using System.Collections.Concurrent;
using System.Runtime.InteropServices.WindowsRuntime;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.GenericAttributeProfile;

namespace BleScanner.Security;

public class CharacteristicEnumerator
{
    private CancellationTokenSource? _cts;
    private bool _isRunning;
    private readonly object _lock = new();

    public event Action<HiddenCharacteristic>? OnCharacteristicFound;
    public event Action<string>? OnLog;
    public event Action<ushort, ushort>? OnProgress;
    public event Action? OnCompleted;

    public bool IsRunning
    {
        get { lock (_lock) return _isRunning; }
        private set { lock (_lock) _isRunning = value; }
    }

    public List<HiddenCharacteristic> DiscoveredCharacteristics { get; } = new();
    public HashSet<ushort> KnownHandles { get; } = new();

    public void PopulateKnownHandles(IEnumerable<GattCharacteristic> characteristics)
    {
        KnownHandles.Clear();
        
        foreach (var characteristic in characteristics)
        {
            try
            {
                var handle = characteristic.AttributeHandle;
                KnownHandles.Add(handle);
                OnLog?.Invoke($"Known handle: 0x{handle:X4} - {characteristic.Uuid}");
            }
            catch
            {
            }
        }
    }

    public async Task EnumerateHandles(
        BluetoothLEDevice device,
        EnumerationConfig config,
        CancellationToken externalCt = default)
    {
        if (IsRunning)
        {
            OnLog?.Invoke("Enumeration already in progress");
            return;
        }

        _cts = CancellationTokenSource.CreateLinkedTokenSource(externalCt);
        var ct = _cts.Token;
        IsRunning = true;
        DiscoveredCharacteristics.Clear();

        OnLog?.Invoke($"Starting handle enumeration: 0x{config.StartHandle:X4} - 0x{config.EndHandle:X4}");

        ushort startHandle = config.Mode switch
        {
            EnumerationMode.Quick => 0x0001,
            EnumerationMode.Full => 0x0001,
            EnumerationMode.CustomRange => config.StartHandle,
            _ => 0x0001
        };

        ushort endHandle = config.Mode switch
        {
            EnumerationMode.Quick => 0x00FF,
            EnumerationMode.Full => 0xFFFF,
            EnumerationMode.CustomRange => config.EndHandle,
            _ => 0x00FF
        };

        var servicesResult = await device.GetGattServicesAsync(BluetoothCacheMode.Uncached);
        if (servicesResult.Status != GattCommunicationStatus.Success)
        {
            OnLog?.Invoke("Failed to connect to device");
            IsRunning = false;
            return;
        }

        var allCharacteristics = new Dictionary<ushort, GattCharacteristic>();
        foreach (var service in servicesResult.Services)
        {
            var charsResult = await service.GetCharacteristicsAsync(BluetoothCacheMode.Uncached);
            if (charsResult.Status == GattCommunicationStatus.Success)
            {
                foreach (var c in charsResult.Characteristics)
                {
                    try
                    {
                        allCharacteristics[c.AttributeHandle] = c;
                    }
                    catch { }
                }
            }
        }

        OnLog?.Invoke($"Found {allCharacteristics.Count} advertised characteristics");
        OnLog?.Invoke($"Scanning handle range 0x{startHandle:X4} to 0x{endHandle:X4}");

        int foundCount = 0;
        int hiddenCount = 0;

        for (ushort handle = startHandle; handle <= endHandle && !ct.IsCancellationRequested; handle++)
        {
            OnProgress?.Invoke(handle, endHandle);

            if (config.SkipKnownHandles && config.KnownHandles.Contains(handle))
            {
                continue;
            }

            if (allCharacteristics.TryGetValue(handle, out var knownChar))
            {
                var known = new HiddenCharacteristic
                {
                    Handle = handle,
                    Uuid = knownChar.Uuid,
                    IsHidden = false,
                    CanRead = knownChar.CharacteristicProperties.HasFlag(GattCharacteristicProperties.Read),
                    CanWrite = knownChar.CharacteristicProperties.HasFlag(GattCharacteristicProperties.Write) ||
                               knownChar.CharacteristicProperties.HasFlag(GattCharacteristicProperties.WriteWithoutResponse),
                    Properties = GetPropertiesString(knownChar.CharacteristicProperties),
                    Status = "Advertised"
                };

                if (known.CanRead)
                {
                    try
                    {
                        var readResult = await knownChar.ReadValueAsync(BluetoothCacheMode.Uncached);
                        if (readResult.Status == GattCommunicationStatus.Success)
                        {
                            known.Value = readResult.Value?.ToArray();
                        }
                    }
                    catch { }
                }

                DiscoveredCharacteristics.Add(known);
                OnCharacteristicFound?.Invoke(known);
                foundCount++;
                continue;
            }

            var result = await TryAccessHandle(device, handle, allCharacteristics.Values);
            if (result != null)
            {
                result.IsHidden = true;
                result.Status = "HIDDEN - Not Advertised";
                DiscoveredCharacteristics.Add(result);
                OnCharacteristicFound?.Invoke(result);
                OnLog?.Invoke($"HIDDEN characteristic found at handle 0x{handle:X4}!");
                foundCount++;
                hiddenCount++;
            }

            if (config.DelayBetweenReadsMs > 0)
            {
                await Task.Delay(config.DelayBetweenReadsMs, ct);
            }
        }

        IsRunning = false;
        OnLog?.Invoke($"Enumeration complete: {foundCount} characteristics found, {hiddenCount} hidden");
        OnCompleted?.Invoke();
    }

    private async Task<HiddenCharacteristic?> TryAccessHandle(
        BluetoothLEDevice device,
        ushort handle,
        IEnumerable<GattCharacteristic> allCharacteristics)
    {
        foreach (var characteristic in allCharacteristics)
        {
            try
            {
                if (characteristic.AttributeHandle != handle)
                {
                    int handleDiff = Math.Abs(characteristic.AttributeHandle - handle);
                    if (handleDiff > 5) continue;
                }

                if (characteristic.CharacteristicProperties.HasFlag(GattCharacteristicProperties.Read))
                {
                    try
                    {
                        var readResult = await characteristic.ReadValueAsync(BluetoothCacheMode.Uncached);
                        if (readResult.Status == GattCommunicationStatus.Success)
                        {
                            return new HiddenCharacteristic
                            {
                                Handle = handle,
                                Uuid = characteristic.Uuid,
                                CanRead = true,
                                CanWrite = characteristic.CharacteristicProperties.HasFlag(GattCharacteristicProperties.Write),
                                Properties = GetPropertiesString(characteristic.CharacteristicProperties),
                                Value = readResult.Value?.ToArray()
                            };
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }

        return null;
    }

    public async Task<HiddenCharacteristic?> TryReadHandle(
        BluetoothLEDevice device,
        ushort handle,
        GattCharacteristic? characteristic = null)
    {
        if (characteristic == null)
        {
            var servicesResult = await device.GetGattServicesAsync(BluetoothCacheMode.Uncached);
            if (servicesResult.Status != GattCommunicationStatus.Success) return null;

            foreach (var service in servicesResult.Services)
            {
                var charsResult = await service.GetCharacteristicsAsync(BluetoothCacheMode.Uncached);
                if (charsResult.Status != GattCommunicationStatus.Success) continue;

                characteristic = charsResult.Characteristics.FirstOrDefault(c =>
                {
                    try { return c.AttributeHandle == handle; }
                    catch { return false; }
                });

                if (characteristic != null) break;
            }
        }

        if (characteristic == null)
        {
            OnLog?.Invoke($"No characteristic found at handle 0x{handle:X4}");
            return null;
        }

        try
        {
            if (!characteristic.CharacteristicProperties.HasFlag(GattCharacteristicProperties.Read))
            {
                OnLog?.Invoke($"Handle 0x{handle:X4} does not support read");
                return new HiddenCharacteristic
                {
                    Handle = handle,
                    Uuid = characteristic.Uuid,
                    CanRead = false,
                    Status = "Read not supported"
                };
            }

            var readResult = await characteristic.ReadValueAsync(BluetoothCacheMode.Uncached);
            if (readResult.Status == GattCommunicationStatus.Success)
            {
                OnLog?.Invoke($"Read handle 0x{handle:X4}: {BitConverter.ToString(readResult.Value.ToArray())}");
                return new HiddenCharacteristic
                {
                    Handle = handle,
                    Uuid = characteristic.Uuid,
                    CanRead = true,
                    Value = readResult.Value.ToArray(),
                    Status = "Read successful"
                };
            }
            else
            {
                OnLog?.Invoke($"Read failed for handle 0x{handle:X4}: {readResult.Status}");
                return new HiddenCharacteristic
                {
                    Handle = handle,
                    Uuid = characteristic.Uuid,
                    CanRead = false,
                    Status = $"Read failed: {readResult.Status}"
                };
            }
        }
        catch (Exception ex)
        {
            OnLog?.Invoke($"Error reading handle 0x{handle:X4}: {ex.Message}");
            return null;
        }
    }

    public async Task<bool> TryWriteHandle(
        BluetoothLEDevice device,
        ushort handle,
        byte[] data,
        GattCharacteristic? characteristic = null)
    {
        if (characteristic == null)
        {
            var servicesResult = await device.GetGattServicesAsync(BluetoothCacheMode.Uncached);
            if (servicesResult.Status != GattCommunicationStatus.Success) return false;

            foreach (var service in servicesResult.Services)
            {
                var charsResult = await service.GetCharacteristicsAsync(BluetoothCacheMode.Uncached);
                if (charsResult.Status != GattCommunicationStatus.Success) continue;

                characteristic = charsResult.Characteristics.FirstOrDefault(c =>
                {
                    try { return c.AttributeHandle == handle; }
                    catch { return false; }
                });

                if (characteristic != null) break;
            }
        }

        if (characteristic == null)
        {
            OnLog?.Invoke($"No characteristic found at handle 0x{handle:X4}");
            return false;
        }

        try
        {
            var canWrite = characteristic.CharacteristicProperties.HasFlag(GattCharacteristicProperties.Write) ||
                          characteristic.CharacteristicProperties.HasFlag(GattCharacteristicProperties.WriteWithoutResponse);

            if (!canWrite)
            {
                OnLog?.Invoke($"Handle 0x{handle:X4} does not support write");
                return false;
            }

            var writer = new Windows.Storage.Streams.DataWriter();
            writer.WriteBytes(data);
            var buffer = writer.DetachBuffer();

            var writeOption = characteristic.CharacteristicProperties.HasFlag(GattCharacteristicProperties.Write)
                ? GattWriteOption.WriteWithResponse
                : GattWriteOption.WriteWithoutResponse;

            var result = await characteristic.WriteValueAsync(buffer, writeOption);

            OnLog?.Invoke($"Write to handle 0x{handle:X4}: {result}");
            return result == GattCommunicationStatus.Success;
        }
        catch (Exception ex)
        {
            OnLog?.Invoke($"Error writing to handle 0x{handle:X4}: {ex.Message}");
            return false;
        }
    }

    public void Stop()
    {
        _cts?.Cancel();
        IsRunning = false;
        OnLog?.Invoke("Enumeration stopped");
    }

    private static string GetPropertiesString(GattCharacteristicProperties props)
    {
        var parts = new List<string>();
        if (props.HasFlag(GattCharacteristicProperties.Read)) parts.Add("R");
        if (props.HasFlag(GattCharacteristicProperties.Write)) parts.Add("W");
        if (props.HasFlag(GattCharacteristicProperties.WriteWithoutResponse)) parts.Add("WNR");
        if (props.HasFlag(GattCharacteristicProperties.Notify)) parts.Add("N");
        if (props.HasFlag(GattCharacteristicProperties.Indicate)) parts.Add("I");
        if (props.HasFlag(GattCharacteristicProperties.Broadcast)) parts.Add("B");
        if (props.HasFlag(GattCharacteristicProperties.AuthenticatedSignedWrites)) parts.Add("ASW");
        if (props.HasFlag(GattCharacteristicProperties.ExtendedProperties)) parts.Add("EXT");
        return string.Join(", ", parts);
    }
}
