namespace NetScope.Desktop.ViewModels;

/// <summary>Pages that poll data only while visible.</summary>
public interface IActivatable
{
    bool IsActive { get; set; }
}
