using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;

namespace NetScope.Desktop.Services;

/// <summary>ObservableCollection with batched add/remove that raise a single Reset (WPF views do not support range notifications).</summary>
public sealed class BulkObservableCollection<T> : ObservableCollection<T>
{
    /// <summary>Small batches raise per-item Add events (cheap with virtualization); large ones raise one Reset.</summary>
    public const int ResetThreshold = 200;

    public void AddRange(IReadOnlyList<T> items)
    {
        if (items.Count == 0) return;
        if (items.Count < ResetThreshold)
        {
            foreach (var i in items) Add(i);
            return;
        }
        CheckReentrancy();
        foreach (var i in items) Items.Add(i);
        RaiseReset();
    }

    public void RemoveFirst(int count)
    {
        count = Math.Min(count, Count);
        if (count <= 0) return;
        CheckReentrancy();
        if (Items is List<T> list) list.RemoveRange(0, count);
        else for (int i = 0; i < count; i++) Items.RemoveAt(0);
        RaiseReset();
    }

    public void ReplaceAll(IEnumerable<T> items)
    {
        CheckReentrancy();
        Items.Clear();
        foreach (var i in items) Items.Add(i);
        RaiseReset();
    }

    private void RaiseReset()
    {
        OnPropertyChanged(new PropertyChangedEventArgs(nameof(Count)));
        OnPropertyChanged(new PropertyChangedEventArgs("Item[]"));
        OnCollectionChanged(new NotifyCollectionChangedEventArgs(NotifyCollectionChangedAction.Reset));
    }
}
