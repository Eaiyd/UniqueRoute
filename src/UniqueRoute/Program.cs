using UniqueRoute.Services;

namespace UniqueRoute;

internal static class Program
{
    [STAThread]
    private static void Main()
    {
        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);

        using var logger = new LoggerService();

        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.ThreadException += (_, e) =>
        {
            logger.Error("Unhandled UI thread exception", e.Exception);
            MessageBox.Show(
                $"An unexpected error occurred:\n{e.Exception.Message}\n\nDetails were saved to the logs folder.",
                "UniqueRoute Error",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error);
        };
        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
        {
            if (e.ExceptionObject is Exception ex)
            {
                logger.Error("Unhandled domain exception", ex);
            }
            else
            {
                logger.Error($"Unhandled domain error: {e.ExceptionObject}");
            }
        };

        if (!EnsureBaseDirectoryWritable(out string? writeError))
        {
            MessageBox.Show(
                $"UniqueRoute needs write permission to its own folder for portable storage (config.json, data/, deps/, logs/).\n\n" +
                $"Folder: {AppContext.BaseDirectory}\n" +
                $"Error: {writeError}\n\n" +
                $"Please move UniqueRoute.exe to a writable folder such as C:\\Tools\\UniqueRoute\\ or your Desktop.",
                "UniqueRoute — Read-Only Folder",
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
            return;
        }

        // Ensure portable folders exist
        foreach (var sub in new[] { "data", "deps", "logs" })
        {
            Directory.CreateDirectory(Path.Combine(AppContext.BaseDirectory, sub));
        }

        using var mainForm = new MainForm(logger);
        Application.Run(mainForm);
    }

    private static bool EnsureBaseDirectoryWritable(out string? error)
    {
        try
        {
            var probe = Path.Combine(AppContext.BaseDirectory, $".write_probe_{Guid.NewGuid():N}.tmp");
            File.WriteAllText(probe, "ok");
            File.Delete(probe);
            error = null;
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }
}
