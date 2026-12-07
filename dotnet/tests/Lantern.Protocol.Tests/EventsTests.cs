// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json.Nodes;
using Xunit;

namespace Lantern.Tests;

/// <summary>Events (SPEC.md § 18): the stream's parser and its bounds, the rules for reading an event, the waits between connections, and the client's stream over a scripted transport.</summary>
public sealed class EventsTests
{
    private static List<RawEvent> FeedAll(SseParser parser, string text) => parser.Feed(Encoding.UTF8.GetBytes(text));

    [Fact]
    public void TheParserReadsEventsWhateverEndsTheLines()
    {
        foreach (var eol in new[] { "\n", "\r", "\r\n" })
        {
            var parser = new SseParser();
            var events = FeedAll(
                parser,
                $"id: e_1{eol}event: ready{eol}data: {{\"schema\":1}}{eol}{eol}: a comment{eol}{eol}data: one{eol}data: two{eol}{eol}");
            Assert.Equal([new RawEvent("ready", "{\"schema\":1}", "e_1"), new RawEvent("message", "one\ntwo", "e_1")], events);
            Assert.True(parser.Seen >= 7);
        }
    }

    [Fact]
    public void TheParserReadsAStreamCutAnywhereByteByByte()
    {
        var parser = new SseParser();
        var bytes = Encoding.UTF8.GetBytes("﻿retry: 2500\r\nid: e_9\r\nevent: save\r\ndata: {\"schema\":1,\"é\":\"ü\"}\r\n\r\n");
        var output = new List<RawEvent>();
        foreach (var b in bytes)
        {
            output.AddRange(parser.Feed([b]));
        }

        Assert.Equal([new RawEvent("save", "{\"schema\":1,\"é\":\"ü\"}", "e_9")], output);
        Assert.Equal(2500, parser.Retry);
        Assert.Equal("e_9", parser.LastId);
    }

    [Fact]
    public void TheParserTakesTheFieldsAsTheStandardSays()
    {
        var parser = new SseParser();
        FeedAll(parser, "retry: 12x\nretry: 1000\nid: a\0b\nid: ok\n");
        Assert.Equal(1000, parser.Retry);
        Assert.Equal("ok", parser.LastId);
        FeedAll(parser, "id\n");
        Assert.Null(parser.LastId);

        // a name without a colon is a field of no value; one it does not know is ignored; an event with no data is nothing
        Assert.Equal([new RawEvent("message", string.Empty, null)], FeedAll(parser, "data\nunknown: 1\n\nevent: x\n\n"));
    }

    [Fact]
    public void TheParserRefusesALineAboveItsBoundAndStaysRefused()
    {
        var parser = new SseParser();
        Assert.Throws<DocumentException>(() => FeedAll(parser, "data: " + new string('x', EventRules.LineLimit) + "\n"));
        Assert.True(parser.Failed);
        Assert.Throws<DocumentException>(() => FeedAll(parser, "data: x\n\n"));
        Assert.Throws<DocumentException>(() => FeedAll(parser, "data: x\n\n"));
    }

    [Fact]
    public void TheParserRefusesAnEventWhoseDataIsAboveItsBound()
    {
        var parser = new SseParser();
        var one = "data: " + new string('x', 2000) + "\n";
        Assert.Throws<DocumentException>(() => FeedAll(parser, one + one + one + "\n"));
    }

    [Fact]
    public void TheParserGivesTheEventsBeforeABrokenLineThenTheError()
    {
        var parser = new SseParser();
        byte[] input = [.. Encoding.UTF8.GetBytes("event: ready\ndata: {\"schema\":1}\n\n"), .. Encoding.UTF8.GetBytes("data: "), 0xff, 0x0a];
        var events = parser.Feed(input);
        Assert.Equal(["ready"], events.Select(e => e.Event));
        Assert.True(parser.Failed);
        Assert.NotNull(parser.TakeError());
        Assert.False(parser.Failed);
    }

    [Fact]
    public void TheParserMeasuresDataInBytesNotInCharacters()
    {
        var parser = new SseParser(100, 10);
        Assert.Throws<DocumentException>(() => FeedAll(parser, "data: " + new string('é', 6) + "\n"));
    }

    [Fact]
    public void AnEventKeepsItsIdItsTypeAndEveryFieldOfItsData()
    {
        var item = EventRules.Read(new RawEvent("request", "{\"schema\":1,\"id\":\"r_1\",\"status\":\"open\",\"x-future\":[1]}", "e_4"));
        Assert.NotNull(item);
        Assert.Equal("e_4", item.Id);
        Assert.Equal("request", item.Event);
        Assert.Equal("open", item.Data.GetProperty("status").GetString());
        Assert.Equal(1, item.Data.GetProperty("x-future")[0].GetInt32());
    }

    [Theory]
    [InlineData("weather", "{\"schema\":1}")]
    [InlineData("message", "{\"schema\":1}")]
    [InlineData("save", "{\"schema\":2}")]
    [InlineData("save", "{\"schema\":0}")]
    [InlineData("save", "{\"x\":1}")]
    [InlineData("save", "[1]")]
    [InlineData("save", "not json")]
    [InlineData("save", "{\"schema\":\"1\"}")]
    public void AReaderSkipsWhatItDoesNotKnow(string type, string data) =>
        Assert.Null(EventRules.Read(new RawEvent(type, data, null)));

    [Fact]
    public void TheEventsOfThisVersionAreKnown() =>
        Assert.Equal(["ready", "library", "request", "pairing", "save", "sync", "shutdown"], EventRules.Known);

    [Fact]
    public void TheWaitsDoubleWhileConnectingFailsWithJitterUpToFiveMinutes()
    {
        var backoff = new Backoff();
        Assert.Equal(1.0, backoff.Next(1000, 1));
        Assert.Equal(2.0, backoff.Next(1000, 0));
        Assert.Equal(4 * 1.25, backoff.Next(1000, 1), 1e-9);
        for (var i = 0; i < 20; i++)
        {
            backoff.Next(1000, 1);
        }

        Assert.Equal(EventRules.BackoffLimit, backoff.Next(1000, 1));
        backoff.Reset();
        Assert.Equal(1.0, backoff.Next(1000, 1));
    }

    [Fact]
    public void ABackoffNeverWaitsLessThanTheServerAsked()
    {
        var backoff = new Backoff();
        Assert.Equal(20.0, backoff.Next(20000, 0));
        Assert.Equal(40.0, backoff.Next(20000, double.NaN));
    }

    [Fact]
    public void AStreamMayBeSilentTwiceItsHeartbeatAndALittleMore()
    {
        Assert.Equal(35.0, EventRules.ReadTimeout(15));
        Assert.Equal(125.0, EventRules.ReadTimeout(null));
        Assert.Equal(125.0, EventRules.ReadTimeout(0));
        Assert.Equal(125.0, EventRules.ReadTimeout(-3));
    }

    // ---- the client's stream, over a scripted transport

    private static FakeTransport Server(Func<TransportRequest, int, TransportResponse> stream)
    {
        var attempts = 0;
        return Shelf.Serve(request => Shelf.Path(request) == "/api/lantern/v1/events"
            ? stream(request, attempts++)
            : Say.Json(404, Say.Problem(404, "not_found")));
    }

    private static List<TransportRequest> StreamRequests(FakeTransport transport) =>
        [.. transport.Requests.Where(r => r.Url.Contains("/events", StringComparison.Ordinal))];

    private static EventsOptions Recording(List<TimeSpan> waits, Action<EventsOptions>? _ = null) => new()
    {
        Sleep = (wait, _) =>
        {
            waits.Add(wait);
            return Task.CompletedTask;
        },
    };

    [Fact]
    public async Task TheStreamResumesWithLastEventIdAfterACutWaitingTheServersRetry()
    {
        var transport = Server((_, attempt) => attempt == 0
            ? ChunkedBody.Events([
                "retry: 1500\nid: e_1\nevent: ready\ndata: {\"schema\":1}\n\n",
                "id: e_2\nevent: library\ndata: {\"schema\":1,\"added\":2}\n\n",
                ": a heartbeat\n\n",
                "id: e_3\nevent: wea",
            ])
            : ChunkedBody.Events(["id: e_4\nevent: save\ndata: {\"schema\":1}\n\n"], hang: true));
        var waits = new List<TimeSpan>();
        var stream = Shelf.Client(transport).Events(Recording(waits));
        var got = new List<string>();
        await foreach (var item in stream.ReadAsync())
        {
            got.Add(item.Event + ":" + item.Id);
            if (got.Count == 3)
            {
                break;
            }
        }

        Assert.Equal(["ready:e_1", "library:e_2", "save:e_4"], got);
        Assert.Equal("e_4", stream.LastId);
        Assert.Equal(1500, stream.Retry);
        Assert.True(stream.Closed);
        var streams = StreamRequests(transport);
        Assert.Equal(2, streams.Count);
        Assert.Null(streams[0].Headers["Last-Event-ID"]);
        Assert.Equal("e_2", streams[1].Headers["Last-Event-ID"]); // the last event dispatched, not the half of one
        Assert.Equal("text/event-stream", streams[0].Headers["Accept"]);
        Assert.Equal([TimeSpan.FromMilliseconds(1500)], waits);
    }

    [Theory]
    [InlineData("retry: 999999999\nid: e_1\nevent: ready\ndata: {\"schema\":1}\n\n", 300000)] // a huge retry is held at five minutes
    [InlineData("retry: 0\nid: e_1\nevent: ready\ndata: {\"schema\":1}\n\n", 1000)] // none is held at one second
    [InlineData("id: e_1\nevent: shutdown\ndata: {\"schema\":1,\"retry\":999999}\n\n", 300000)] // a shutdown's too
    public async Task TheWaitTheServerDictatesIsHeldWithinOneSecondAndFiveMinutes(string first, int expected)
    {
        var transport = Server((_, attempt) => attempt == 0
            ? ChunkedBody.Events([first, "id: e_2\nevent: wea"])
            : ChunkedBody.Events(["id: e_4\nevent: save\ndata: {\"schema\":1}\n\n"], hang: true));
        var waits = new List<TimeSpan>();
        var stream = Shelf.Client(transport).Events(Recording(waits));
        await foreach (var item in stream.ReadAsync())
        {
            if (item.Event == "save")
            {
                break;
            }
        }

        Assert.Equal([TimeSpan.FromMilliseconds(expected)], waits);
    }

    [Fact]
    public async Task TheStreamDoesNotConnectBeforeItIsReadAndEndsWhenClosed()
    {
        var transport = Server((_, _) => ChunkedBody.Events([], hang: true));
        var stream = Shelf.Client(transport).Events();
        await Task.Delay(20);
        Assert.Empty(transport.Requests);
        var done = Task.Run(async () =>
        {
            var seen = new List<ServerEvent>();
            await foreach (var item in stream.ReadAsync())
            {
                seen.Add(item);
            }

            return seen;
        });
        await Task.Delay(100);
        Assert.Contains(transport.Requests, r => Shelf.Path(r).EndsWith("/events", StringComparison.Ordinal));
        stream.Close();
        Assert.Empty(await done.WaitAsync(TimeSpan.FromSeconds(10)));
        Assert.True(stream.Closed);
    }

    [Fact]
    public async Task TheStreamEndsAtACutWhenItDoesNotReconnect()
    {
        var transport = Server((_, _) => ChunkedBody.Events(["id: e_1\nevent: ready\ndata: {\"schema\":1}\n\n"]));
        var stream = Shelf.Client(transport).Events(new EventsOptions { Reconnect = false });
        var got = new List<string>();
        await foreach (var item in stream.ReadAsync())
        {
            got.Add(item.Event);
        }

        Assert.Equal(["ready"], got);
        Assert.Single(StreamRequests(transport));
    }

    [Fact]
    public async Task TheStreamLeavesAtShutdownAndWaitsTheServersRetry()
    {
        var transport = Server((_, attempt) => attempt == 0
            ? ChunkedBody.Events(
                ["retry: 1000\nid: e_1\nevent: shutdown\ndata: {\"schema\":1,\"retry\":30}\n\nid: e_2\nevent: library\ndata: {\"schema\":1}\n\n"],
                hang: true)
            : ChunkedBody.Events(["id: e_5\nevent: ready\ndata: {\"schema\":1}\n\n"], hang: true));
        var waits = new List<TimeSpan>();
        var stream = Shelf.Client(transport).Events(Recording(waits));
        var got = new List<string>();
        await foreach (var item in stream.ReadAsync())
        {
            got.Add(item.Event);
            if (got.Count == 3)
            {
                break;
            }
        }

        Assert.Equal(["shutdown", "library", "ready"], got);
        Assert.Equal([TimeSpan.FromSeconds(30)], waits);
    }

    [Fact]
    public async Task TheStreamWaitsOutA429AndStartsAgainFromNowAfterA410()
    {
        var transport = Server((_, attempt) => attempt switch
        {
            0 => Say.Json(429, Say.Problem(429, "slow_down"), null, null, ("Retry-After", "7")),
            1 => ChunkedBody.Events(["id: e_1\nevent: ready\ndata: {\"schema\":1}\n\n"]),
            2 => Say.Json(410, Say.Problem(410, "gone")),
            _ => ChunkedBody.Events(["id: e_9\nevent: ready\ndata: {\"schema\":1}\n\n"], hang: true),
        });
        var waits = new List<TimeSpan>();
        var stream = Shelf.Client(transport).Events(Recording(waits));
        var seen = new List<string>();
        while (!seen.Contains("e_9"))
        {
            try
            {
                await foreach (var item in stream.ReadAsync())
                {
                    seen.Add(item.Id ?? string.Empty);
                    if (item.Id == "e_9")
                    {
                        break;
                    }
                }
            }
            catch (ProblemException error)
            {
                seen.Add(error.Kind.ToString());
            }
        }

        Assert.Equal(TimeSpan.FromSeconds(7), waits[0]);
        Assert.Equal(["e_1", "Gone", "e_9"], seen);
        Assert.Equal([null, null, "e_1", null], StreamRequests(transport).Select(r => r.Headers["Last-Event-ID"]));
    }

    [Fact]
    public async Task TheStreamGivesARefusalItCannotMendThenEnds()
    {
        var transport = Server((_, _) => Say.Json(403, Say.Problem(403, "forbidden")));
        var stream = Shelf.Client(transport).Events();
        var error = await Assert.ThrowsAsync<ProblemException>(async () =>
        {
            await foreach (var item in stream.ReadAsync())
            {
                Assert.Fail("no event: " + item);
            }
        });
        Assert.Equal(ProblemKind.Forbidden, error.Kind);
        Assert.True(stream.Closed);
    }

    [Fact]
    public async Task TheStreamRefusesAnAnswerThatIsNotAnEventStream()
    {
        var transport = Server((_, _) => Say.Json(200, "{\"schema\":1}"));
        var stream = Shelf.Client(transport).Events();
        await Assert.ThrowsAsync<UnexpectedResponseException>(async () =>
        {
            await foreach (var item in stream.ReadAsync())
            {
                Assert.Fail("no event: " + item);
            }
        });
    }

    [Fact]
    public async Task TheStreamIsRefusedWhenItBreaksABoundOfSection13AfterWhatCameBefore()
    {
        var transport = Server((_, _) => ChunkedBody.Events([
            "id: e_1\nevent: ready\ndata: {\"schema\":1}\n\n",
            "id: e_2\nevent: library\ndata: " + new string('x', 9000) + "\n\n",
        ]));
        var stream = Shelf.Client(transport).Events();
        var got = new List<string>();
        await Assert.ThrowsAsync<DocumentException>(async () =>
        {
            await foreach (var item in stream.ReadAsync())
            {
                got.Add(item.Event);
            }
        });
        Assert.Equal(["ready"], got);
        Assert.True(stream.Closed);
        Assert.Single(StreamRequests(transport)); // and it does not connect again
    }

    [Fact]
    public async Task TheStreamAsksThePlatformAndRefusesALastEventIdThatIsNoToken()
    {
        var transport = Server((_, _) => ChunkedBody.Events([], hang: true));
        var client = Shelf.Client(transport);
        var stream = client.Events(new EventsOptions { Platform = "switch", Since = "c_abc" });
        using var cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(150));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
        {
            await foreach (var item in stream.ReadAsync(cancel.Token))
            {
                Assert.Fail("no event: " + item);
            }
        });
        var request = StreamRequests(transport)[0];
        Assert.Contains("platform=switch", request.Url, StringComparison.Ordinal);
        Assert.Equal("c_abc", request.Headers["Last-Event-ID"]);
        Assert.True(stream.Closed);

        var bad = client.Events(new EventsOptions { Since = "a\nb" });
        await Assert.ThrowsAsync<DocumentException>(async () =>
        {
            await foreach (var item in bad.ReadAsync())
            {
                Assert.Fail("no event: " + item);
            }
        });
    }

    // ---- the long poll

    private static string ChangesDocument()
    {
        var events = new JsonArray();
        foreach (var (id, type, data) in new (string, string, string)[]
        {
            ("e_1", "ready", "{\"schema\":1}"),
            ("e_2", "request", "{\"schema\":1,\"id\":\"r_1\",\"x-future\":true}"),
            ("e_3", "weather", "{\"schema\":1}"),
            ("e_4", "save", "{\"schema\":2}"),
            ("e_5", "shutdown", "{\"schema\":1}"),
            ("e_6", "sync", "{\"schema\":1}"),
        })
        {
            events.Add(new JsonObject { ["id"] = id, ["event"] = type, ["data"] = JsonNode.Parse(data) });
        }

        return new JsonObject { ["schema"] = 1, ["added"] = new JsonArray(), ["removed"] = new JsonArray(), ["since"] = "c_next", ["events"] = events }.ToJsonString();
    }

    [Fact]
    public async Task ALongPollGivesTheEventsByTheRulesOfSection18AndTheToken()
    {
        var transport = Shelf.Serve(_ => Say.Json(200, ChangesDocument()));
        var (events, token) = await Shelf.Client(transport).PollEventsAsync("c_prev", 90);
        Assert.Equal(["e_2", "e_6"], events.Select(e => e.Id));
        Assert.True(events[0].Data.GetProperty("x-future").GetBoolean());
        Assert.Equal("c_next", token);
        var query = Shelf.Query(transport.Requests[^1]);
        Assert.Contains("since=c_prev", query, StringComparison.Ordinal);
        Assert.Contains("wait=60", query, StringComparison.Ordinal); // lowered to limits.wait
    }

    [Fact]
    public async Task ALongPollRefusesASinceThatIsNoToken()
    {
        var client = Shelf.Client(Shelf.Serve(_ => Say.Json(200, ChangesDocument())));
        await Assert.ThrowsAsync<DocumentException>(() => client.WaitChangesAsync(string.Empty, 5));
    }
}
