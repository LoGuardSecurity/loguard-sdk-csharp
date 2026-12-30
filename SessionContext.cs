using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Http;

namespace LoGuard.Sdk;

/// <summary>Session / account context for LoGuard entity analytics.
/// Raw values never leave the application: meta["ctx"] = "s=&lt;hex&gt;; a=&lt;hex&gt;", each value being
/// HMAC-SHA256(key, "&lt;kind&gt;|&lt;value&gt;") truncated to 128 bits. The key is derived from the project
/// API key (LOGUARD_CONTEXT_KEY overrides it). Identical to the Python, PHP, Node, Go and Java SDKs.</summary>
public static class SessionContext
{
    /// <summary>Server-side session cookies whose value is a stable session id.</summary>
    public static readonly string[] DefaultSessionCookies =
        [".AspNetCore.Session", "ASP.NET_SessionId", "sessionid", "PHPSESSID", "JSESSIONID", "connect.sid"];

    private const int MaxRaw = 4096;

    public static byte[]? Key(string? apiKey)
    {
        string? explicitKey = Environment.GetEnvironmentVariable("LOGUARD_CONTEXT_KEY")?.Trim();
        if (!string.IsNullOrEmpty(explicitKey)) return SHA256.HashData(Encoding.UTF8.GetBytes("ctx|" + explicitKey));
        if (string.IsNullOrWhiteSpace(apiKey)) return null;
        return SHA256.HashData(Encoding.UTF8.GetBytes("lg-ctx-v1|" + apiKey));
    }

    public static string? Hash(string kind, string? value, byte[]? key)
    {
        if (key is null || string.IsNullOrEmpty(value) || value.Length > MaxRaw) return null;
        byte[] mac = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(kind + "|" + value));
        return Convert.ToHexString(mac, 0, 16).ToLowerInvariant();
    }

    public static Dictionary<string, object> Meta(string? session, string? account, byte[]? key)
    {
        var parts = new List<string>(2);
        if (Hash("s", session, key) is { } s) parts.Add("s=" + s);
        if (Hash("a", account, key) is { } a) parts.Add("a=" + a);
        return parts.Count == 0 ? new() : new() { ["ctx"] = string.Join("; ", parts) };
    }

    internal static string? FromCookies(HttpContext ctx, IEnumerable<string> names)
    {
        foreach (var n in names)
            if (ctx.Request.Cookies.TryGetValue(n, out var v) && !string.IsNullOrEmpty(v)) return v;
        return null;
    }
}
