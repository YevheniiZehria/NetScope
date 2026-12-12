namespace NetScope.Domain;

/// <summary>One decoded field; <see cref="Offset"/>/<see cref="Length"/> are byte positions in the frame, used to highlight the hex view.</summary>
public sealed record ProtocolField(string Name, string Value, int Offset, int Length)
{
    public string Text => $"{Name}: {Value}";
}

/// <summary>A protocol layer (Ethernet, IPv4, TCP, DNS …) or sub-section, Wireshark style.</summary>
public sealed class ProtocolLayerNode(string name, int offset, int length)
{
    public string Name { get; } = name;
    public int Offset { get; } = offset;
    public int Length { get; set; } = length;
    public List<ProtocolField> Fields { get; } = [];
    public List<ProtocolLayerNode> Children { get; } = [];

    public string Text => Name;
    /// <summary>Fields first, then sub-layers; bound by the TreeView's HierarchicalDataTemplate.</summary>
    public IEnumerable<object> Items => Fields.Cast<object>().Concat(Children);

    public ProtocolField Add(string name, string value, int offset, int length)
    {
        var f = new ProtocolField(name, value, offset, length);
        Fields.Add(f);
        return f;
    }

    public ProtocolLayerNode AddChild(string name, int offset, int length)
    {
        var n = new ProtocolLayerNode(name, offset, length);
        Children.Add(n);
        return n;
    }

    public IEnumerable<ProtocolLayerNode> Descendants() => Children.SelectMany(c => c.Descendants().Prepend(c));
}
