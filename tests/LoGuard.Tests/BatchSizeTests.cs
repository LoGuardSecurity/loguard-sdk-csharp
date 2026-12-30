using System.Text;
using System.Text.Json;
using LoGuard.Sdk;
using LoGuard.Tests.TestSupport;
using Xunit;

namespace LoGuard.Tests;

/// <summary>Ingest refuses requests over 1 MiB: a burst of large bodies must not cost the whole batch.</summary>
public class BatchSizeTests
{
    [Fact]
    public async Task LargeAndUnserializableEvents_DoNotCostOthersDelivery()
    {
        using var server = new MockHttpServer();
        var client = new LoGuardClient("test-key", baseUrl: server.BaseUrl, retries: 1, allowInsecureTransport: true);
        var cycle = new Dictionary<string, object>();
        cycle["self"] = cycle;
        client.TryQueueHttp(new EventInput("http_request", "192.0.2.1", "/bad", 200, Meta: cycle));
        for (var i = 0; i < 60; i++)
            client.TryQueueHttp(new EventInput("http_request", "192.0.2.1", $"/n{i}", 200,
                Meta: new Dictionary<string, object> { ["body"] = new string('x', 32000) }));
        await client.StopHttpDeliveryAsync();

        Assert.All(server.Requests, r => Assert.True(Encoding.UTF8.GetByteCount(r.Body) < 1024 * 1024));
        var paths = server.Requests.SelectMany(r => JsonDocument.Parse(r.Body).RootElement.GetProperty("events").EnumerateArray()
            .Select(e => e.GetProperty("path").GetString())).ToHashSet();
        Assert.Equal(60, paths.Count);
    }
}
