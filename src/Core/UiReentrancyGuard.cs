using System;
using System.Collections.Generic;
using System.Text;

namespace WinSecurePC.Core
{
    /// <summary>
    /// Universal, thread-safe UI &amp; state-synchronization re-entrancy barrier, recursion-depth limiter,
    /// coalescing refresh gate, and deterministic context-fingerprint change detector.
    ///
    /// Eliminates synchronous callback ping-pong loops (STATUS_STACK_OVERFLOW / 0xc00000fd) everywhere
    /// UI workspaces, tab routers, license gates, and IPC response handlers synchronize shared state:
    ///   1. ScopeToken (IDisposable struct): exception-safe try/finally depth tracking per named scope
    ///      plus a hard per-thread total cascade ceiling so mutual A -&gt; B -&gt; C -&gt; A loops cannot exhaust stack.
    ///   2. Coalesced Iterative Refresh: runs nested refresh requests iteratively (O(1) stack frames, max 2 passes)
    ///      instead of recursing on the call stack or dropping distinct target arguments.
    ///   3. Rate-Limited Diagnostic Telemetry: records intercepted cycles once per window without log flooding
    ///      or control-character injection.
    /// </summary>
    public static class UiReentrancyGuard
    {
        public const int DefaultMaxCascadeDepth = 12;
        private const int MaxDiagnosticMessageChars = 320;
        private static readonly TimeSpan DiagnosticCooldown = TimeSpan.FromSeconds(30);

        [ThreadStatic]
        private static Dictionary<string, int> _threadScopeDepths;

        [ThreadStatic]
        private static int _threadTotalCascadeDepth;

        private static readonly object _diagSync = new object();
        private static readonly Dictionary<string, DateTime> _lastDiagnosticByScope =
            new Dictionary<string, DateTime>(StringComparer.Ordinal);
        private static long _totalInterceptedCycles;

        public static long TotalInterceptedCycles
        {
            get { return System.Threading.Interlocked.Read(ref _totalInterceptedCycles); }
        }

        public static int CurrentThreadCascadeDepth
        {
            get { return _threadTotalCascadeDepth; }
        }

        public static int GetCurrentScopeDepth(string scopeKey)
        {
            if (string.IsNullOrEmpty(scopeKey) || _threadScopeDepths == null) return 0;
            int depth;
            return _threadScopeDepths.TryGetValue(scopeKey, out depth) ? depth : 0;
        }

        public static bool IsScopeActive(string scopeKey)
        {
            return GetCurrentScopeDepth(scopeKey) > 0;
        }

        /// <summary>
        /// Attempts to enter a named UI/state synchronization scope on the current thread.
        /// Always wrap in a <c>using</c> block so the depth counter unwinds deterministically even on exceptions.
        /// </summary>
        public static bool TryEnter(
            string scopeKey,
            int maxScopeDepth,
            out ScopeToken token,
            string diagnosticBaseDir = null)
        {
            string normalizedKey = string.IsNullOrEmpty(scopeKey) ? "ui.default" : scopeKey;
            int allowedDepth = maxScopeDepth < 1 ? 1 : maxScopeDepth;

            if (_threadScopeDepths == null)
            {
                _threadScopeDepths = new Dictionary<string, int>(StringComparer.Ordinal);
            }

            int currentDepth;
            if (!_threadScopeDepths.TryGetValue(normalizedKey, out currentDepth))
            {
                currentDepth = 0;
            }

            if (currentDepth >= allowedDepth || _threadTotalCascadeDepth >= DefaultMaxCascadeDepth)
            {
                System.Threading.Interlocked.Increment(ref _totalInterceptedCycles);
                EmitRateLimitedCycleDiagnostic(normalizedKey, currentDepth, _threadTotalCascadeDepth, diagnosticBaseDir);
                token = default(ScopeToken);
                return false;
            }

            _threadScopeDepths[normalizedKey] = currentDepth + 1;
            _threadTotalCascadeDepth++;
            token = new ScopeToken(normalizedKey, true);
            return true;
        }

        private static void ExitScope(string normalizedKey)
        {
            if (_threadTotalCascadeDepth > 0)
            {
                _threadTotalCascadeDepth--;
            }

            if (_threadScopeDepths == null || string.IsNullOrEmpty(normalizedKey))
            {
                return;
            }

            int currentDepth;
            if (_threadScopeDepths.TryGetValue(normalizedKey, out currentDepth))
            {
                if (currentDepth <= 1)
                {
                    _threadScopeDepths.Remove(normalizedKey);
                }
                else
                {
                    _threadScopeDepths[normalizedKey] = currentDepth - 1;
                }
            }
        }

        private static void EmitRateLimitedCycleDiagnostic(
            string scopeKey,
            int scopeDepth,
            int cascadeDepth,
            string baseDir)
        {
            if (string.IsNullOrEmpty(baseDir)) return;

            DateTime now = DateTime.UtcNow;
            bool shouldLog = false;
            lock (_diagSync)
            {
                DateTime lastUtc;
                if (!_lastDiagnosticByScope.TryGetValue(scopeKey, out lastUtc) ||
                    (now - lastUtc) >= DiagnosticCooldown)
                {
                    _lastDiagnosticByScope[scopeKey] = now;
                    if (_lastDiagnosticByScope.Count > 256)
                    {
                        _lastDiagnosticByScope.Clear();
                        _lastDiagnosticByScope[scopeKey] = now;
                    }
                    shouldLog = true;
                }
            }

            if (!shouldLog) return;

            try
            {
                string safeScope = SanitizeLogToken(scopeKey);
                string msg = string.Format(
                    "Intercepted re-entrant UI callback cycle on scope '{0}' (scopeDepth={1}, cascadeDepth={2}); recursion blocked cleanly.",
                    safeScope,
                    scopeDepth,
                    cascadeDepth);
                EventLogStore.AppendFallbackAppDiagnosticLine(baseDir, "WARN", "ui-reentrancy-guard", msg);
            }
            catch
            {
            }
        }

        private static string SanitizeLogToken(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return "unknown";
            int cap = raw.Length > MaxDiagnosticMessageChars ? MaxDiagnosticMessageChars : raw.Length;
            StringBuilder sb = new StringBuilder(cap);
            for (int i = 0; i < cap; i++)
            {
                char ch = raw[i];
                if (char.IsControl(ch) || ch == '\u202E' || ch == '\u202D' || ch == '\u202A' || ch == '\u202B' || ch == '\u202C')
                {
                    continue;
                }
                sb.Append(ch);
            }
            return sb.Length > 0 ? sb.ToString() : "unknown";
        }

        /// <summary>
        /// Computes a canonical, allocation-light structural signature of <see cref="ActiveAccountContextDto"/>
        /// so background 1.5s telemetry ticks do not trigger destructive Admin table/input resets when
        /// authentication, role, MFA, billing, and effective permissions have not changed.
        /// </summary>
        public static string ComputeAccountContextSignature(ActiveAccountContextDto ctx)
        {
            if (ctx == null) return "null";

            StringBuilder sb = new StringBuilder(256);
            sb.Append(ctx.IsAuthenticated ? '1' : '0').Append('|');
            sb.Append(ctx.AccountId ?? "").Append('|');
            sb.Append(ctx.Username ?? "").Append('|');
            sb.Append(ctx.Role ?? "").Append('|');
            sb.Append(ctx.IsPlatformOwner ? '1' : '0').Append('|');
            sb.Append(ctx.CanOpenAdminConsole ? '1' : '0').Append('|');
            sb.Append(ctx.MfaRequired ? '1' : '0').Append('|');
            sb.Append(ctx.MfaEnabled ? '1' : '0').Append('|');
            sb.Append(ctx.ActiveMfaMethod ?? "").Append('|');
            sb.Append(ctx.RequireMfaForPrivileged ? '1' : '0').Append('|');
            sb.Append(ctx.RequireMfaForAllUsers ? '1' : '0').Append('|');
            sb.Append(ctx.RequireExplicitSignIn ? '1' : '0').Append('|');
            sb.Append(ctx.SubscriptionId ?? "").Append('|');
            sb.Append(ctx.PlanTierLevel).Append('|');
            sb.Append(ctx.SubscriptionBillingState ?? "").Append('|');

            if (ctx.AllowedPermissionIds != null && ctx.AllowedPermissionIds.Count > 0)
            {
                string[] copy = new string[ctx.AllowedPermissionIds.Count];
                for (int i = 0; i < ctx.AllowedPermissionIds.Count; i++)
                {
                    copy[i] = (ctx.AllowedPermissionIds[i] ?? "").ToLowerInvariant();
                }
                Array.Sort(copy, StringComparer.Ordinal);
                for (int i = 0; i < copy.Length; i++)
                {
                    if (i > 0) sb.Append(',');
                    sb.Append(copy[i]);
                }
            }
            return sb.ToString();
        }

        public struct ScopeToken : IDisposable
        {
            private readonly string _scopeKey;
            private bool _active;

            internal ScopeToken(string scopeKey, bool active)
            {
                _scopeKey = scopeKey;
                _active = active;
            }

            public void Dispose()
            {
                if (_active)
                {
                    _active = false;
                    ExitScope(_scopeKey);
                }
            }
        }
    }

    /// <summary>
    /// Instance-level iterative coalescing gate for UI refresh commands that accept an optional target key
    /// (such as <c>RequestRefreshOverview(inspectTargetAccountId)</c>).
    ///
    /// - Prevents synchronous A -&gt; B -&gt; A recursion (`O(1)` stack frames).
    /// - Ignores redundant self-triggered `null`/same-target bounces while a refresh is already active.
    /// - If a nested caller explicitly requests a *different* non-empty target key while pass 1 is active,
    ///   executes at most one iterative follow-up pass in a flat `while` loop without growing the call stack.
    /// </summary>
    public sealed class CoalescingStringRefreshGate
    {
        private bool _inProgress;
        private string _activeNormalizedArg;
        private bool _hasDeferredArg;
        private string _deferredArg;

        public bool IsRefreshing
        {
            get { return _inProgress; }
        }

        public void Execute(string requestedArg, Func<string, string> resolveDefaultArg, Action<string> refreshBody)
        {
            if (refreshBody == null) return;

            string effectiveArg = string.IsNullOrWhiteSpace(requestedArg)
                ? (resolveDefaultArg != null ? resolveDefaultArg(requestedArg) : null)
                : requestedArg.Trim();
            string normRequested = string.IsNullOrWhiteSpace(effectiveArg) ? "" : effectiveArg;

            if (_inProgress)
            {
                // Ignore redundant null/same-target feedback bounces triggered by our own context update callback.
                if (!string.IsNullOrWhiteSpace(requestedArg) &&
                    !string.Equals(normRequested, _activeNormalizedArg, StringComparison.OrdinalIgnoreCase))
                {
                    _hasDeferredArg = true;
                    _deferredArg = effectiveArg;
                }
                return;
            }

            _inProgress = true;
            _hasDeferredArg = false;
            _deferredArg = null;
            try
            {
                string currentArg = effectiveArg;
                int passCount = 0;
                while (passCount < 2)
                {
                    passCount++;
                    _activeNormalizedArg = string.IsNullOrWhiteSpace(currentArg) ? "" : currentArg;
                    _hasDeferredArg = false;
                    _deferredArg = null;

                    refreshBody(currentArg);

                    if (!_hasDeferredArg)
                    {
                        break;
                    }
                    currentArg = _deferredArg;
                }
            }
            finally
            {
                _inProgress = false;
                _activeNormalizedArg = null;
                _hasDeferredArg = false;
                _deferredArg = null;
            }
        }
    }
}
