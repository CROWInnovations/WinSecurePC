using System;
using System.IO;
using System.Reflection;
using System.ServiceProcess;
using System.Threading;
using WinSecurePC.Core;

[assembly: AssemblyTitle("WinSecurePC Firewall & GeoIP Guard Service")]
[assembly: AssemblyProduct("WinSecurePC Endpoint Firewall & Threat Defense")]
[assembly: AssemblyCompany("CROW Innovations")]
[assembly: AssemblyVersion("6.6.11.0")]
[assembly: AssemblyFileVersion("6.6.11.0")]
[assembly: AssemblyInformationalVersion("6.6.11")]

namespace WinSecurePC.Service
{
    public sealed class WinSecurePcWindowsService : ServiceBase
    {
        private ConnectionTrackerEngine _engine;
        private LocalIpcServer _ipc;
        private string _baseDir;

        public WinSecurePcWindowsService()
        {
            ServiceName = AppConstants.ServiceName;
            CanStop = true;
            CanShutdown = true;
            AutoLog = true;
        }

        public void StartEngineInteractive()
        {
            OnStart(new string[0]);
        }

        public void StopEngineInteractive()
        {
            OnStop();
        }

        protected override void OnStart(string[] args)
        {
            string exeDir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
            string baseDir = ResolveProjectBaseDir(exeDir);
            _baseDir = baseDir;

            try
            {
                _engine = new ConnectionTrackerEngine(baseDir);
                _ipc = new LocalIpcServer(_engine);
                _ipc.Start();
                if (!Environment.UserInteractive)
                {
                    _engine.StartServiceTrayWatchdog(exeDir);
                }

                ThreadPool.QueueUserWorkItem(delegate
                {
                    try
                    {
                        _engine.Start();
                    }
                    catch (Exception startEx)
                    {
                        if (_engine != null && _engine.LogStore != null)
                        {
                            _engine.LogStore.AppendAppCrash("service-start", startEx, "Background engine startup failed");
                        }
                        else
                        {
                            EventLogStore.AppendFallbackAppDiagnosticLine(_baseDir, "CRASH", "service-start", startEx.GetType().FullName + ": " + startEx.Message);
                        }
                    }
                });
            }
            catch (Exception ex)
            {
                EventLogStore.AppendFallbackAppDiagnosticLine(_baseDir, "CRASH", "service-start", "OnStart failed: " + ex.GetType().FullName + ": " + ex.Message);
                throw;
            }
        }

        protected override void OnStop()
        {
            try
            {
                if (_engine != null && _engine.LogStore != null)
                {
                    _engine.LogStore.AppendAppLog("INFO", "service", "WinSecurePC service stopping cleanly.");
                }
            }
            catch { }

            if (_ipc != null)
            {
                _ipc.Dispose();
                _ipc = null;
            }
            if (_engine != null)
            {
                _engine.Dispose();
                _engine = null;
            }
        }

        protected override void OnShutdown()
        {
            OnStop();
            base.OnShutdown();
        }

        public static string ResolveProjectBaseDir(string startDir)
        {
            string cur = startDir;
            for (int i = 0; i < 4 && !string.IsNullOrEmpty(cur); i++)
            {
                if (File.Exists(Path.Combine(cur, "data", "geoip.bin")))
                {
                    return cur;
                }
                DirectoryInfo parent = Directory.GetParent(cur);
                cur = parent != null ? parent.FullName : null;
            }
            return startDir;
        }
    }

    internal static class Program
    {
        private static int Main(string[] args)
        {
            string startupBaseDir = WinSecurePcWindowsService.ResolveProjectBaseDir(
                Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location));

            AppDomain.CurrentDomain.UnhandledException += delegate(object s, UnhandledExceptionEventArgs ue)
            {
                Exception uex = ue != null ? (ue.ExceptionObject as Exception) : null;
                string detail = uex != null
                    ? (uex.GetType().FullName + ": " + uex.Message + " | stack=" + (uex.StackTrace ?? "").Replace("\r", " ").Replace("\n", " <- "))
                    : ("Unhandled non-CLS exception (IsTerminating=" + (ue != null && ue.IsTerminating) + ")");
                EventLogStore.AppendFallbackAppDiagnosticLine(startupBaseDir, "CRASH", "service-crash", detail);
            };
            System.Threading.Tasks.TaskScheduler.UnobservedTaskException += delegate(object s, System.Threading.Tasks.UnobservedTaskExceptionEventArgs te)
            {
                if (te != null && te.Exception != null)
                {
                    EventLogStore.AppendFallbackAppDiagnosticLine(startupBaseDir, "ERROR", "service-task", te.Exception.GetType().FullName + ": " + te.Exception.Message);
                    try { te.SetObserved(); } catch { }
                }
            };

            bool consoleMode = false;
            if (args != null)
            {
                for (int i = 0; i < args.Length; i++)
                {
                    if (string.Equals(args[i], "--console", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(args[i], "-c", StringComparison.OrdinalIgnoreCase))
                    {
                        consoleMode = true;
                    }
                }
            }

            if (consoleMode || Environment.UserInteractive)
            {
                Console.WriteLine("[WinSecurePC.Service] Starting interactive WFP & Connection Tracking daemon...");
                WinSecurePcWindowsService svc = new WinSecurePcWindowsService();
                try
                {
                    svc.StartEngineInteractive();
                    Console.WriteLine("[WinSecurePC.Service] Active on local pipe \\\\.\\pipe\\" + AppConstants.PipeName + " (Press Ctrl+C to stop)");
                    ManualResetEvent quit = new ManualResetEvent(false);
                    Console.CancelKeyPress += delegate(object s, ConsoleCancelEventArgs e)
                    {
                        e.Cancel = true;
                        quit.Set();
                    };
                    quit.WaitOne();
                }
                finally
                {
                    svc.StopEngineInteractive();
                }
                return 0;
            }

            ServiceBase.Run(new ServiceBase[] { new WinSecurePcWindowsService() });
            return 0;
        }
    }
}
