using System.Runtime.InteropServices;

namespace UniqueRoute.Services;

public sealed class GlobalHotkey : IDisposable
{
    public const int WmHotkey = 0x0312;

    private const uint ModAlt = 0x0001;
    private const uint ModControl = 0x0002;
    private const uint ModShift = 0x0004;
    private const uint ModWin = 0x0008;
    private const uint ModNoRepeat = 0x4000;

    private readonly IntPtr _windowHandle;
    private readonly int _id;
    private readonly LoggerService _logger;
    private bool _registered;

    public GlobalHotkey(IntPtr windowHandle, int id, LoggerService logger)
    {
        _windowHandle = windowHandle;
        _id = id;
        _logger = logger;
    }

    public int Id => _id;

    public bool TryRegister(string hotkeyText)
    {
        Unregister();
        if (!OperatingSystem.IsWindows() || _windowHandle == IntPtr.Zero)
            return false;

        if (!TryParseHotkey(hotkeyText, out uint modifiers, out uint vk))
        {
            _logger.Warn($"Invalid global hotkey format: '{hotkeyText}'. Expected e.g. Ctrl+Shift+R.");
            return false;
        }

        try
        {
            _registered = RegisterHotKey(_windowHandle, _id, modifiers | ModNoRepeat, vk);
            if (!_registered)
            {
                _logger.Warn($"Could not register global hotkey '{hotkeyText}' (already in use by another app). Continuing without global hotkey.");
            }
            else
            {
                _logger.Info($"Global hotkey registered: {hotkeyText}");
            }
            return _registered;
        }
        catch (Exception ex)
        {
            _logger.Warn($"Global hotkey registration failed: {ex.Message}");
            return false;
        }
    }

    public void Unregister()
    {
        if (!_registered || _windowHandle == IntPtr.Zero || !OperatingSystem.IsWindows())
            return;

        try
        {
            UnregisterHotKey(_windowHandle, _id);
        }
        catch
        {
            // Ignore shutdown errors.
        }
        finally
        {
            _registered = false;
        }
    }

    public static bool TryParseHotkey(string input, out uint modifiers, out uint virtualKey)
    {
        modifiers = 0;
        virtualKey = 0;
        if (string.IsNullOrWhiteSpace(input)) return false;

        var parts = input.Split('+', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (parts.Length == 0) return false;

        Keys key = Keys.None;
        foreach (var part in parts)
        {
            switch (part.ToUpperInvariant())
            {
                case "CTRL":
                case "CONTROL":
                    modifiers |= ModControl;
                    break;
                case "SHIFT":
                    modifiers |= ModShift;
                    break;
                case "ALT":
                    modifiers |= ModAlt;
                    break;
                case "WIN":
                case "META":
                    modifiers |= ModWin;
                    break;
                default:
                    if (Enum.TryParse<Keys>(part, true, out var parsedKey))
                    {
                        key = parsedKey;
                    }
                    else if (part.Length == 1 && char.IsLetterOrDigit(part[0]))
                    {
                        key = (Keys)char.ToUpperInvariant(part[0]);
                    }
                    else
                    {
                        return false;
                    }
                    break;
            }
        }

        if (key == Keys.None) return false;
        virtualKey = (uint)key;
        return true;
    }

    public void Dispose() => Unregister();

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool RegisterHotKey(IntPtr hWnd, int id, uint fsModifiers, uint vk);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool UnregisterHotKey(IntPtr hWnd, int id);
}
