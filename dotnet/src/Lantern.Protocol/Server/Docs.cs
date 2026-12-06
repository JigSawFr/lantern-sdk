// SPDX-License-Identifier: MIT

using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lantern.Server;

/// <summary>Documents as the server copies and completes them: a model's JSON with its <c>schema</c> set or left out.</summary>
internal static class Docs
{
    /// <summary>The document without its <c>schema</c>, as a library keeps it.</summary>
    public static JsonElement Bare(JsonObject document)
    {
        document.Remove("schema");
        return JsonSerializer.SerializeToElement(document);
    }

    /// <summary>The document with <paramref name="name"/> set to <paramref name="value"/>.</summary>
    public static JsonElement With(JsonObject document, string name, string value)
    {
        document[name] = value;
        return JsonSerializer.SerializeToElement(document);
    }

    /// <summary>The document as a reply shows it: its <c>schema</c> first.</summary>
    public static JsonObject Replied(JsonObject document)
    {
        var o = new JsonObject { ["schema"] = Documents.Schema };
        foreach (var (key, value) in document)
        {
            if (key != "schema")
            {
                o[key] = value?.DeepClone();
            }
        }

        return o;
    }
}
