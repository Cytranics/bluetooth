using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.GenericAttributeProfile;
using Windows.Devices.Enumeration;

namespace BleScanner.Security;

public class SecurityAnalyzer
{
    public event Action<string>? OnLog;
    public event Action<SecurityAnalysisResult>? OnAnalysisComplete;

    public async Task<SecurityAnalysisResult> AnalyzeAsync(BluetoothLEDevice device)
    {
        var result = new SecurityAnalysisResult();

        OnLog?.Invoke($"Starting security analysis for {device.Name ?? device.BluetoothAddress.ToString("X12")}");

        try
        {
            await AnalyzeConnectionSecurity(device, result);
        }
        catch (Exception ex)
        {
            OnLog?.Invoke($"Error analyzing connection security: {ex.Message}");
        }

        try
        {
            await AnalyzePairingCapabilities(device, result);
        }
        catch (Exception ex)
        {
            OnLog?.Invoke($"Error analyzing pairing: {ex.Message}");
        }

        try
        {
            await AnalyzeGattSecurity(device, result);
        }
        catch (Exception ex)
        {
            OnLog?.Invoke($"Error analyzing GATT security: {ex.Message}");
        }

        try
        {
            IdentifyVulnerabilities(result);
        }
        catch (Exception ex)
        {
            OnLog?.Invoke($"Error identifying vulnerabilities: {ex.Message}");
        }

        result.AnalysisComplete = true;
        OnAnalysisComplete?.Invoke(result);
        OnLog?.Invoke("Security analysis complete");

        return result;
    }

    private async Task AnalyzeConnectionSecurity(BluetoothLEDevice device, SecurityAnalysisResult result)
    {
        OnLog?.Invoke("Analyzing connection security...");

        try
        {
            var connectionStatus = device.ConnectionStatus;
            result.RawFlags.Add(new SecurityFlag
            {
                Name = "Connection Status",
                Value = connectionStatus.ToString(),
                Description = "Current connection state",
                Status = connectionStatus == BluetoothConnectionStatus.Connected 
                    ? SecurityCheckResult.Secure 
                    : SecurityCheckResult.Unknown
            });
        }
        catch (Exception ex)
        {
            OnLog?.Invoke($"Could not get connection status: {ex.Message}");
        }

        try
        {
            var deviceInfo = await DeviceInformation.CreateFromIdAsync(device.DeviceId);
            if (deviceInfo != null)
            {
                result.RawFlags.Add(new SecurityFlag
                {
                    Name = "Device Kind",
                    Value = deviceInfo.Kind.ToString(),
                    Description = "Type of device connection"
                });

                if (deviceInfo.Pairing != null)
                {
                    result.IsBonded = deviceInfo.Pairing.IsPaired;
                    result.RawFlags.Add(new SecurityFlag
                    {
                        Name = "Paired/Bonded",
                        Value = result.IsBonded ? "Yes" : "No",
                        Description = "Device has been paired/bonded",
                        Status = result.IsBonded ? SecurityCheckResult.Secure : SecurityCheckResult.Warning
                    });

                    var canPair = deviceInfo.Pairing.CanPair;
                    result.RawFlags.Add(new SecurityFlag
                    {
                        Name = "Can Pair",
                        Value = canPair ? "Yes" : "No",
                        Description = "Device supports pairing"
                    });

                    var protectionLevel = deviceInfo.Pairing.ProtectionLevel;
                    result.RawFlags.Add(new SecurityFlag
                    {
                        Name = "Protection Level",
                        Value = protectionLevel.ToString(),
                        Description = "Required security level for pairing",
                        Status = protectionLevel switch
                        {
                            DevicePairingProtectionLevel.EncryptionAndAuthentication => SecurityCheckResult.Secure,
                            DevicePairingProtectionLevel.Encryption => SecurityCheckResult.Warning,
                            DevicePairingProtectionLevel.None => SecurityCheckResult.Vulnerable,
                            _ => SecurityCheckResult.Unknown
                        }
                    });

                    result.IsEncrypted = protectionLevel != DevicePairingProtectionLevel.None;
                    result.IsMitmProtected = protectionLevel == DevicePairingProtectionLevel.EncryptionAndAuthentication;
                }
            }
        }
        catch (Exception ex)
        {
            OnLog?.Invoke($"Could not get device information: {ex.Message}");
        }
    }

    private async Task AnalyzePairingCapabilities(BluetoothLEDevice device, SecurityAnalysisResult result)
    {
        OnLog?.Invoke("Analyzing pairing capabilities...");

        try
        {
            var deviceInfo = await DeviceInformation.CreateFromIdAsync(device.DeviceId);
            if (deviceInfo?.Pairing != null)
            {
                if (deviceInfo.Pairing.IsPaired)
                {
                    result.PairingMode = DeterminePairingModeFromProtection(deviceInfo.Pairing.ProtectionLevel);
                }
                else
                {
                    result.PairingMode = PairingMode.None;
                }
            }
        }
        catch (Exception ex)
        {
            OnLog?.Invoke($"Could not analyze pairing: {ex.Message}");
        }

        result.RawFlags.Add(new SecurityFlag
        {
            Name = "Pairing Mode",
            Value = result.PairingModeText,
            Description = "Authentication method used for pairing",
            Status = result.PairingModeStatus
        });
    }

    private async Task AnalyzeGattSecurity(BluetoothLEDevice device, SecurityAnalysisResult result)
    {
        OnLog?.Invoke("Analyzing GATT security requirements...");

        var servicesResult = await device.GetGattServicesAsync(BluetoothCacheMode.Uncached);
        if (servicesResult.Status != GattCommunicationStatus.Success)
        {
            OnLog?.Invoke($"Failed to get GATT services: {servicesResult.Status}");
            return;
        }

        int protectedCharacteristics = 0;
        int unprotectedCharacteristics = 0;
        int totalCharacteristics = 0;

        foreach (var service in servicesResult.Services)
        {
            var charsResult = await service.GetCharacteristicsAsync(BluetoothCacheMode.Uncached);
            if (charsResult.Status != GattCommunicationStatus.Success) continue;

            foreach (var characteristic in charsResult.Characteristics)
            {
                totalCharacteristics++;

                var protectionLevel = await TestCharacteristicProtection(characteristic);

                if (protectionLevel == GattProtectionLevel.AuthenticationRequired ||
                    protectionLevel == GattProtectionLevel.EncryptionRequired ||
                    protectionLevel == GattProtectionLevel.EncryptionAndAuthenticationRequired)
                {
                    protectedCharacteristics++;
                }
                else
                {
                    if (characteristic.CharacteristicProperties.HasFlag(GattCharacteristicProperties.Write) ||
                        characteristic.CharacteristicProperties.HasFlag(GattCharacteristicProperties.WriteWithoutResponse))
                    {
                        unprotectedCharacteristics++;
                    }
                }
            }
        }

        result.RawFlags.Add(new SecurityFlag
        {
            Name = "Protected Characteristics",
            Value = $"{protectedCharacteristics}/{totalCharacteristics}",
            Description = "Characteristics requiring authentication/encryption",
            Status = protectedCharacteristics > 0 ? SecurityCheckResult.Secure : SecurityCheckResult.Warning
        });

        result.RawFlags.Add(new SecurityFlag
        {
            Name = "Unprotected Writable",
            Value = unprotectedCharacteristics.ToString(),
            Description = "Writable characteristics without protection",
            Status = unprotectedCharacteristics == 0 ? SecurityCheckResult.Secure : SecurityCheckResult.Vulnerable
        });

        if (unprotectedCharacteristics > 0)
        {
            result.Vulnerabilities.Add($"{unprotectedCharacteristics} writable characteristics have no authentication requirement");
        }
    }

    private async Task<GattProtectionLevel> TestCharacteristicProtection(GattCharacteristic characteristic)
    {
        try
        {
            if (characteristic.CharacteristicProperties.HasFlag(GattCharacteristicProperties.Read))
            {
                var readResult = await characteristic.ReadValueAsync(BluetoothCacheMode.Uncached);
                if (readResult.Status == GattCommunicationStatus.AccessDenied)
                {
                    return GattProtectionLevel.AuthenticationRequired;
                }
                else if (readResult.Status == GattCommunicationStatus.ProtocolError)
                {
                    var protocolError = readResult.ProtocolError;
                    if (protocolError == 0x05 || protocolError == 0x0F)
                    {
                        return GattProtectionLevel.AuthenticationRequired;
                    }
                }
            }

            return GattProtectionLevel.Plain;
        }
        catch
        {
            return GattProtectionLevel.Plain;
        }
    }

    private static PairingMode DeterminePairingModeFromProtection(DevicePairingProtectionLevel level)
    {
        return level switch
        {
            DevicePairingProtectionLevel.None => PairingMode.None,
            DevicePairingProtectionLevel.Encryption => PairingMode.JustWorks,
            DevicePairingProtectionLevel.EncryptionAndAuthentication => PairingMode.Passkey,
            _ => PairingMode.Unknown
        };
    }

    private void IdentifyVulnerabilities(SecurityAnalysisResult result)
    {
        OnLog?.Invoke("Identifying potential vulnerabilities...");

        if (!result.IsEncrypted)
        {
            result.Vulnerabilities.Add("Communication is not encrypted - data can be sniffed");
        }

        if (!result.IsMitmProtected)
        {
            result.Vulnerabilities.Add("No MITM protection - vulnerable to man-in-the-middle attacks");
        }

        if (result.PairingMode == PairingMode.None)
        {
            result.Vulnerabilities.Add("Device accepts connections without pairing");
        }

        if (result.PairingMode == PairingMode.JustWorks)
        {
            result.Vulnerabilities.Add("Just Works pairing provides no protection against passive eavesdropping during pairing");
        }

        if (result.EncryptionKeySize > 0 && result.EncryptionKeySize < 16)
        {
            result.Vulnerabilities.Add($"Encryption key size ({result.EncryptionKeySize} bytes) may be vulnerable to KNOB attack (CVE-2019-9506)");
        }

        if (!result.UsesSecureConnections)
        {
            result.Vulnerabilities.Add("Legacy pairing used - LE Secure Connections not enabled");
        }

        if (!result.IsBonded)
        {
            result.Vulnerabilities.Add("Device is not bonded - session keys not stored securely");
        }
    }

    public SecurityAnalysisResult AnalyzeFromAdvertisement(byte[]? advertisementData, ushort? appearance = null)
    {
        var result = new SecurityAnalysisResult();

        if (advertisementData != null && advertisementData.Length > 0)
        {
            var flags = ParseAdvertisementFlags(advertisementData);
            foreach (var flag in flags)
            {
                result.RawFlags.Add(flag);
            }
        }

        if (appearance.HasValue)
        {
            result.RawFlags.Add(new SecurityFlag
            {
                Name = "Appearance",
                Value = $"0x{appearance.Value:X4}",
                Description = GetAppearanceDescription(appearance.Value)
            });
        }

        result.AnalysisComplete = true;
        return result;
    }

    private List<SecurityFlag> ParseAdvertisementFlags(byte[] data)
    {
        var flags = new List<SecurityFlag>();

        if (data.Length > 0)
        {
            var adFlags = data[0];

            flags.Add(new SecurityFlag
            {
                Name = "LE Limited Discoverable",
                Value = (adFlags & 0x01) != 0 ? "Yes" : "No",
                Description = "Device is in limited discoverable mode"
            });

            flags.Add(new SecurityFlag
            {
                Name = "LE General Discoverable",
                Value = (adFlags & 0x02) != 0 ? "Yes" : "No",
                Description = "Device is in general discoverable mode"
            });

            flags.Add(new SecurityFlag
            {
                Name = "BR/EDR Not Supported",
                Value = (adFlags & 0x04) != 0 ? "Yes" : "No",
                Description = "Device does not support Classic Bluetooth"
            });

            flags.Add(new SecurityFlag
            {
                Name = "LE+BR/EDR Controller",
                Value = (adFlags & 0x08) != 0 ? "Yes" : "No",
                Description = "Controller supports both LE and BR/EDR"
            });

            flags.Add(new SecurityFlag
            {
                Name = "LE+BR/EDR Host",
                Value = (adFlags & 0x10) != 0 ? "Yes" : "No",
                Description = "Host supports both LE and BR/EDR"
            });
        }

        return flags;
    }

    private static string GetAppearanceDescription(ushort appearance)
    {
        return (appearance >> 6) switch
        {
            0 => "Unknown",
            1 => "Phone",
            2 => "Computer",
            3 => "Watch",
            4 => "Clock",
            5 => "Display",
            6 => "Remote Control",
            7 => "Eye Glasses",
            8 => "Tag",
            9 => "Keyring",
            10 => "Media Player",
            11 => "Barcode Scanner",
            12 => "Thermometer",
            13 => "Heart Rate Sensor",
            14 => "Blood Pressure",
            15 => "HID",
            16 => "Glucose Meter",
            17 => "Running Walking Sensor",
            18 => "Cycling",
            _ => $"Category {appearance >> 6}"
        };
    }
}
