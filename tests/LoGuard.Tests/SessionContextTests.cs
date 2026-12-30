using LoGuard.Sdk;
using Xunit;

public class SessionContextTests
{
    [Fact]
    public void MatchesOtherSdksByteForByte()
    {
        var meta = SessionContext.Meta("raw-session-cookie-value", "42", SessionContext.Key("lg_live_test_key"));
        Assert.Equal("s=f9814f3acb2c30785818a29c7501e85c; a=9a08d1e7d7d8743576d7f20b39d0b325", meta["ctx"]);
    }

    [Fact]
    public void EmptyWithoutKeyOrValues()
    {
        Assert.Empty(SessionContext.Meta("sid", "1", null));
        Assert.Empty(SessionContext.Meta(null, "", SessionContext.Key("k")));
    }
}
