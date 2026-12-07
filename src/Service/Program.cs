using System;
using System.IO;
using System.Reflection;
using System.ServiceProcess;
using System.Threading;
using WinSecurePC.Core;

namespace WinSecurePC.Service
{
    public sealed class WinSecurePcWindowsService : ServiceBase
    {
        private ConnectionTrackerEngine _engine;
        private LocalIpcServer _ipc;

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

            _engine = new ConnectionTrackerEngine(baseDir);
            _ipc = new LocalIpcServer(_engine);
            _ipc.Start();

            ThreadPool.QueueUserWorkItem(delegate
            {
                try { _engine.Start(); } catch { }
            });
        }

        protected override void OnStop()
        {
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
