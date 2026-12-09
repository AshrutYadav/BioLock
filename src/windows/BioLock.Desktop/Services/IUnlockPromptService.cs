namespace BioLock.Desktop.Services;

public interface IUnlockPromptService
{
    Task<bool> PromptForUnlockAsync(string targetDisplayName, CancellationToken cancellationToken = default);
}
