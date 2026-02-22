using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace BleScanner.Security;

public class SessionManager
{
    private static readonly string AppDataPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
        "BleScopePro",
        "SecuritySessions"
    );

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    public SessionManager()
    {
        EnsureDirectoryExists();
    }

    private static void EnsureDirectoryExists()
    {
        if (!Directory.Exists(AppDataPath))
        {
            Directory.CreateDirectory(AppDataPath);
        }
    }

    #region Fuzzing Sessions

    public void SaveFuzzSession(FuzzSession session, string? filePath = null)
    {
        filePath ??= Path.Combine(AppDataPath, $"fuzz_{session.SessionId}.json");
        var json = JsonSerializer.Serialize(session, JsonOptions);
        File.WriteAllText(filePath, json);
    }

    public FuzzSession? LoadFuzzSession(string filePath)
    {
        if (!File.Exists(filePath)) return null;

        var json = File.ReadAllText(filePath);
        return JsonSerializer.Deserialize<FuzzSession>(json, JsonOptions);
    }

    public List<FuzzSession> GetRecentFuzzSessions(int count = 10)
    {
        var sessions = new List<FuzzSession>();
        var files = Directory.GetFiles(AppDataPath, "fuzz_*.json")
            .OrderByDescending(f => File.GetLastWriteTime(f))
            .Take(count);

        foreach (var file in files)
        {
            var session = LoadFuzzSession(file);
            if (session != null)
            {
                sessions.Add(session);
            }
        }

        return sessions;
    }

    #endregion

    #region Replay Sessions

    public void SaveReplaySession(ReplaySession session, string? filePath = null)
    {
        filePath ??= Path.Combine(AppDataPath, $"replay_{session.SessionId}.json");
        var json = JsonSerializer.Serialize(session, JsonOptions);
        File.WriteAllText(filePath, json);
    }

    public ReplaySession? LoadReplaySession(string filePath)
    {
        if (!File.Exists(filePath)) return null;

        var json = File.ReadAllText(filePath);
        return JsonSerializer.Deserialize<ReplaySession>(json, JsonOptions);
    }

    public List<ReplaySession> GetRecentReplaySessions(int count = 10)
    {
        var sessions = new List<ReplaySession>();
        var files = Directory.GetFiles(AppDataPath, "replay_*.json")
            .OrderByDescending(f => File.GetLastWriteTime(f))
            .Take(count);

        foreach (var file in files)
        {
            var session = LoadReplaySession(file);
            if (session != null)
            {
                sessions.Add(session);
            }
        }

        return sessions;
    }

    #endregion

    #region Vulnerability Reports

    public void ExportVulnerabilityReportJson(VulnerabilityScanResult result, string filePath)
    {
        var json = JsonSerializer.Serialize(result, JsonOptions);
        File.WriteAllText(filePath, json);
    }

    public void ExportVulnerabilityReportHtml(VulnerabilityScanResult result, string filePath)
    {
        var sb = new StringBuilder();

        sb.AppendLine("<!DOCTYPE html>");
        sb.AppendLine("<html lang=\"en\">");
        sb.AppendLine("<head>");
        sb.AppendLine("  <meta charset=\"UTF-8\">");
        sb.AppendLine("  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">");
        sb.AppendLine($"  <title>BLE Security Report - {result.DeviceName}</title>");
        sb.AppendLine("  <style>");
        sb.AppendLine("    * { box-sizing: border-box; margin: 0; padding: 0; }");
        sb.AppendLine("    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0a1628; color: #e2e8f0; padding: 24px; }");
        sb.AppendLine("    .container { max-width: 1000px; margin: 0 auto; }");
        sb.AppendLine("    h1 { color: #f8fafc; margin-bottom: 8px; }");
        sb.AppendLine("    h2 { color: #94a3b8; font-size: 18px; margin: 24px 0 12px; }");
        sb.AppendLine("    .meta { color: #64748b; margin-bottom: 24px; }");
        sb.AppendLine("    .summary { display: flex; gap: 12px; margin-bottom: 24px; flex-wrap: wrap; }");
        sb.AppendLine("    .badge { padding: 6px 12px; border-radius: 6px; font-weight: 600; font-size: 14px; }");
        sb.AppendLine("    .critical { background: #7f1d1d; }");
        sb.AppendLine("    .high { background: #7c2d12; }");
        sb.AppendLine("    .medium { background: #78350f; }");
        sb.AppendLine("    .low { background: #14532d; }");
        sb.AppendLine("    .card { background: #0f1f3d; border: 1px solid #1a365d; border-radius: 8px; padding: 16px; margin-bottom: 12px; }");
        sb.AppendLine("    .vuln-header { display: flex; align-items: center; gap: 12px; margin-bottom: 8px; }");
        sb.AppendLine("    .vuln-title { font-weight: 600; color: #f8fafc; }");
        sb.AppendLine("    .cve { color: #60a5fa; text-decoration: none; font-size: 13px; }");
        sb.AppendLine("    .cve:hover { text-decoration: underline; }");
        sb.AppendLine("    .vuln-desc { color: #94a3b8; font-size: 14px; margin-bottom: 8px; }");
        sb.AppendLine("    .vuln-remediation { color: #22c55e; font-size: 13px; }");
        sb.AppendLine("    .section { margin-bottom: 32px; }");
        sb.AppendLine("    .secure-list { list-style: none; }");
        sb.AppendLine("    .secure-list li { padding: 8px 0; border-bottom: 1px solid #1a365d; display: flex; justify-content: space-between; }");
        sb.AppendLine("    .secure-list li:last-child { border-bottom: none; }");
        sb.AppendLine("    .status-secure { color: #22c55e; }");
        sb.AppendLine("    .status-warning { color: #f59e0b; }");
        sb.AppendLine("    .status-vulnerable { color: #ef4444; }");
        sb.AppendLine("  </style>");
        sb.AppendLine("</head>");
        sb.AppendLine("<body>");
        sb.AppendLine("  <div class=\"container\">");

        sb.AppendLine($"    <h1>BLE Security Report</h1>");
        sb.AppendLine($"    <p class=\"meta\">Device: {result.DeviceName} ({result.DeviceAddress})<br>Scan Date: {result.ScanTime:yyyy-MM-dd HH:mm:ss UTC}<br>Duration: {result.ScanDuration.TotalSeconds:F1}s</p>");

        sb.AppendLine("    <div class=\"summary\">");
        sb.AppendLine($"      <span class=\"badge critical\">{result.CriticalCount} Critical</span>");
        sb.AppendLine($"      <span class=\"badge high\">{result.HighCount} High</span>");
        sb.AppendLine($"      <span class=\"badge medium\">{result.MediumCount} Medium</span>");
        sb.AppendLine($"      <span class=\"badge low\">{result.LowCount} Low</span>");
        sb.AppendLine("    </div>");

        if (result.SecurityAnalysis != null)
        {
            sb.AppendLine("    <div class=\"section\">");
            sb.AppendLine("      <h2>Security Configuration</h2>");
            sb.AppendLine("      <div class=\"card\">");
            sb.AppendLine("        <ul class=\"secure-list\">");
            sb.AppendLine($"          <li><span>Pairing Mode</span><span class=\"{GetStatusClass(result.SecurityAnalysis.PairingModeStatus)}\">{result.SecurityAnalysis.PairingModeText}</span></li>");
            sb.AppendLine($"          <li><span>Encryption</span><span class=\"{GetStatusClass(result.SecurityAnalysis.EncryptionStatus)}\">{(result.SecurityAnalysis.IsEncrypted ? "Enabled" : "Disabled")}</span></li>");
            sb.AppendLine($"          <li><span>MITM Protection</span><span class=\"{GetStatusClass(result.SecurityAnalysis.MitmStatus)}\">{(result.SecurityAnalysis.IsMitmProtected ? "Protected" : "Vulnerable")}</span></li>");
            sb.AppendLine($"          <li><span>LE Secure Connections</span><span class=\"{GetStatusClass(result.SecurityAnalysis.SecureConnectionsStatus)}\">{(result.SecurityAnalysis.UsesSecureConnections ? "Yes" : "Legacy")}</span></li>");
            sb.AppendLine($"          <li><span>Bonded</span><span>{(result.SecurityAnalysis.IsBonded ? "Yes" : "No")}</span></li>");
            sb.AppendLine($"          <li><span>Key Size</span><span class=\"{GetStatusClass(result.SecurityAnalysis.KeySizeStatus)}\">{(result.SecurityAnalysis.EncryptionKeySize > 0 ? $"{result.SecurityAnalysis.EncryptionKeySize} bytes" : "Unknown")}</span></li>");
            sb.AppendLine("        </ul>");
            sb.AppendLine("      </div>");
            sb.AppendLine("    </div>");
        }

        var vulnerableFindings = result.Findings.Where(f => f.IsVulnerable).ToList();
        if (vulnerableFindings.Count > 0)
        {
            sb.AppendLine("    <div class=\"section\">");
            sb.AppendLine("      <h2>Vulnerabilities Found</h2>");

            foreach (var vuln in vulnerableFindings.OrderByDescending(v => v.Severity))
            {
                var severityClass = vuln.Severity.ToString().ToLowerInvariant();
                sb.AppendLine("      <div class=\"card\">");
                sb.AppendLine("        <div class=\"vuln-header\">");
                sb.AppendLine($"          <span class=\"badge {severityClass}\">{vuln.SeverityText}</span>");
                sb.AppendLine($"          <span class=\"vuln-title\">{vuln.Name}</span>");
                if (!string.IsNullOrEmpty(vuln.CveId) && vuln.CveId != "N/A")
                {
                    sb.AppendLine($"          <a class=\"cve\" href=\"{vuln.NvdUrl}\" target=\"_blank\">{vuln.CveId}</a>");
                }
                sb.AppendLine("        </div>");
                sb.AppendLine($"        <p class=\"vuln-desc\">{vuln.Description}</p>");
                sb.AppendLine($"        <p class=\"vuln-remediation\">Remediation: {vuln.Remediation}</p>");
                sb.AppendLine("      </div>");
            }

            sb.AppendLine("    </div>");
        }

        var notVulnerable = result.Findings.Where(f => !f.IsVulnerable).ToList();
        if (notVulnerable.Count > 0)
        {
            sb.AppendLine("    <div class=\"section\">");
            sb.AppendLine("      <h2>Checks Passed</h2>");
            sb.AppendLine("      <div class=\"card\">");
            sb.AppendLine("        <ul class=\"secure-list\">");
            foreach (var check in notVulnerable)
            {
                sb.AppendLine($"          <li><span>{check.Name}</span><span class=\"status-secure\">Not Vulnerable</span></li>");
            }
            sb.AppendLine("        </ul>");
            sb.AppendLine("      </div>");
            sb.AppendLine("    </div>");
        }

        sb.AppendLine("  </div>");
        sb.AppendLine("</body>");
        sb.AppendLine("</html>");

        File.WriteAllText(filePath, sb.ToString());
    }

    private static string GetStatusClass(SecurityCheckResult status)
    {
        return status switch
        {
            SecurityCheckResult.Secure => "status-secure",
            SecurityCheckResult.Warning => "status-warning",
            SecurityCheckResult.Vulnerable => "status-vulnerable",
            _ => ""
        };
    }

    public void ExportVulnerabilityReportCsv(VulnerabilityScanResult result, string filePath)
    {
        var sb = new StringBuilder();

        sb.AppendLine("CVE ID,Name,Severity,Vulnerable,Description,Detection Method,Remediation");

        foreach (var finding in result.Findings)
        {
            sb.AppendLine($"\"{finding.CveId}\",\"{finding.Name}\",\"{finding.SeverityText}\",\"{finding.IsVulnerable}\",\"{EscapeCsv(finding.Description)}\",\"{EscapeCsv(finding.DetectionMethod)}\",\"{EscapeCsv(finding.Remediation)}\"");
        }

        File.WriteAllText(filePath, sb.ToString());
    }

    private static string EscapeCsv(string value)
    {
        return value.Replace("\"", "\"\"").Replace("\n", " ").Replace("\r", "");
    }

    #endregion

    #region Enumeration Results

    public void SaveEnumerationResults(List<HiddenCharacteristic> characteristics, string deviceAddress, string? filePath = null)
    {
        filePath ??= Path.Combine(AppDataPath, $"enum_{deviceAddress}_{DateTime.UtcNow:yyyyMMdd_HHmmss}.json");

        var data = new
        {
            DeviceAddress = deviceAddress,
            ScanTime = DateTime.UtcNow,
            Characteristics = characteristics.Select(c => new
            {
                Handle = c.HandleHex,
                Uuid = c.UuidString,
                c.Properties,
                Value = c.ValueHex,
                c.IsHidden,
                c.CanRead,
                c.CanWrite,
                c.Status
            })
        };

        var json = JsonSerializer.Serialize(data, JsonOptions);
        File.WriteAllText(filePath, json);
    }

    #endregion

    #region Session History

    public void SaveSessionHistory(string deviceAddress, string deviceName, string sessionType)
    {
        var historyFile = Path.Combine(AppDataPath, "session_history.json");
        List<SessionHistoryEntry> history;

        if (File.Exists(historyFile))
        {
            var json = File.ReadAllText(historyFile);
            history = JsonSerializer.Deserialize<List<SessionHistoryEntry>>(json, JsonOptions) ?? new List<SessionHistoryEntry>();
        }
        else
        {
            history = new List<SessionHistoryEntry>();
        }

        history.Insert(0, new SessionHistoryEntry
        {
            DeviceAddress = deviceAddress,
            DeviceName = deviceName,
            SessionType = sessionType,
            Timestamp = DateTime.UtcNow
        });

        if (history.Count > 100)
        {
            history = history.Take(100).ToList();
        }

        var updatedJson = JsonSerializer.Serialize(history, JsonOptions);
        File.WriteAllText(historyFile, updatedJson);
    }

    public List<SessionHistoryEntry> GetSessionHistory()
    {
        var historyFile = Path.Combine(AppDataPath, "session_history.json");

        if (!File.Exists(historyFile))
        {
            return new List<SessionHistoryEntry>();
        }

        var json = File.ReadAllText(historyFile);
        return JsonSerializer.Deserialize<List<SessionHistoryEntry>>(json, JsonOptions) ?? new List<SessionHistoryEntry>();
    }

    #endregion

    #region Cleanup

    public void CleanupOldSessions(int daysToKeep = 30)
    {
        var cutoffDate = DateTime.UtcNow.AddDays(-daysToKeep);
        var files = Directory.GetFiles(AppDataPath, "*.json");

        foreach (var file in files)
        {
            if (File.GetLastWriteTimeUtc(file) < cutoffDate)
            {
                try
                {
                    File.Delete(file);
                }
                catch
                {
                }
            }
        }
    }

    public long GetStorageUsed()
    {
        if (!Directory.Exists(AppDataPath))
        {
            return 0;
        }

        return Directory.GetFiles(AppDataPath, "*", SearchOption.AllDirectories)
            .Sum(f => new FileInfo(f).Length);
    }

    #endregion
}

public class SessionHistoryEntry
{
    public string DeviceAddress { get; set; } = string.Empty;
    public string DeviceName { get; set; } = string.Empty;
    public string SessionType { get; set; } = string.Empty;
    public DateTime Timestamp { get; set; }
}
