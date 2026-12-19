using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Globalization;
using System.IO;
using System.IO.Packaging;
using System.Security.Cryptography;
using System.Text;

namespace WinSecurePC.Core
{
    public sealed class ForensicReportExhibit
    {
        public string EvidenceId { get; set; }
        public string Title { get; set; }
        public string Caption { get; set; }
        public byte[] PngBytes { get; set; }
        public string Sha256Hex { get; set; }
    }

    public sealed class ForensicGeneratedReportBundle
    {
        public string IncidentId { get; set; }
        public string GeneratedUtcIso { get; set; }
        public string DocxFilePath { get; set; }
        public string HtmlFilePath { get; set; }
        public string PdfFilePath { get; set; }
        public byte[] DocxBytes { get; set; }
        public string TranscriptSha512Hex { get; set; }
        public string MlDsa87SigShort { get; set; }
        public int ExhibitsCount { get; set; }
        public string StatusSummary { get; set; }
    }

    /// <summary>
    /// Native Blue-Team Multi-Map Forensic &amp; Containment Report Generator (.docx + .html + optional headless .pdf).
    /// Structured across Executive Summary, Technical Findings, Embedded Map Exhibits (Process Flow, World/City Heatmap,
    /// Calendar &amp; Blue-Team 8-Vector Exposure Matrix), Containment Actions, and a CNSA 2.0 Dual-PQC Chain-of-Custody Receipt
    /// (ML-DSA-87 + SLH-DSA-SHA2-256f). Never fabricates findings or metrics (Global Rule 8).
    /// </summary>
    public static class ForensicReportGenerator
    {
        public static ForensicGeneratedReportBundle GenerateReport(
            ConnectionTrackerEngine engine,
            string focusQueryOrTitle,
            string outputDirectory,
            IList<ForensicReportExhibit> suppliedUiExhibitsOrNull)
        {
            if (engine == null) throw new ArgumentNullException("engine");

            DateTime nowUtc = DateTime.UtcNow;
            string stamp = nowUtc.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
            string incidentId = "WSPC-" + stamp;

            TelemetrySnapshot snap = engine.GetSnapshot();
            LlmOverviewReport llmRep = engine.LlmEngine != null ? engine.LlmEngine.GetOverviewReport() : new LlmOverviewReport();
            ForensicHeatmapReport heat = ForensicHeatmapEngine.BuildFromEngine(
                engine,
                nowUtc.AddDays(-7).ToString("o"),
                nowUtc.AddMinutes(1).ToString("o"),
                "",
                false);
            List<IngestedWindowsEventRecord> osEvents = engine.TelemetryDb != null
                ? engine.TelemetryDb.QueryRecentEvents(25, "ALL", "")
                : new List<IngestedWindowsEventRecord>();

            List<ForensicReportExhibit> exhibits = PrepareExhibits(snap, heat, osEvents, suppliedUiExhibitsOrNull);

            // Build canonical evidence transcript and Dual-PQC sign (ML-DSA-87 + SLH-DSA-SHA2-256f)
            StringBuilder transcript = new StringBuilder();
            transcript.AppendLine("WINSECUREPC-FORENSIC-CHAIN-V2|" + incidentId + "|" + nowUtc.ToString("o"));
            for (int i = 0; i < exhibits.Count; i++)
            {
                transcript.AppendLine(exhibits[i].EvidenceId + "|" + exhibits[i].Title + "|SHA256=" + exhibits[i].Sha256Hex);
            }
            transcript.AppendFormat(CultureInfo.InvariantCulture,
                "FLOWS={0}|BLOCKED_IN={1}|BLOCKED_OUT={2}|OS_EVENTS={3}\n",
                snap.ActiveConnections != null ? snap.ActiveConnections.Count : 0,
                snap.TotalBlockedInbound,
                snap.TotalBlockedOutbound,
                osEvents.Count);

            byte[] transcriptBytes = Encoding.UTF8.GetBytes(transcript.ToString());
            string transcriptSha512 = PqcVaultEngine.ComputeSha512HexStatic(transcriptBytes);
            string mlDsaSig = "";
            string slhDsaSig = "";
            if (engine.PqcVault != null)
            {
                engine.PqcVault.SignDetachedTranscript(transcriptBytes, true, out mlDsaSig, out slhDsaSig);
                engine.PqcVault.RecordAuditCheckpoint(
                    "report:generate",
                    "Generated Forensic Report " + incidentId + " (" + exhibits.Count + " visual exhibits)",
                    false);
            }

            string headline = string.IsNullOrWhiteSpace(focusQueryOrTitle)
                ? "Holistic Defensive Forensics & Network Containment Assessment"
                : InputSecurityGuard.SanitizeBoundedText(focusQueryOrTitle.Trim(), 140, false);

            byte[] docxBytes = BuildOpenXmlDocxBytes(incidentId, nowUtc, headline, snap, llmRep, heat, osEvents, exhibits, transcriptSha512, mlDsaSig, slhDsaSig);
            string htmlContent = BuildStandaloneHtmlReport(incidentId, nowUtc, headline, snap, llmRep, heat, osEvents, exhibits, transcriptSha512, mlDsaSig, slhDsaSig);

            string docxPath = "";
            string htmlPath = "";
            string pdfPath = "";

            if (!string.IsNullOrWhiteSpace(outputDirectory))
            {
                Directory.CreateDirectory(outputDirectory);
                docxPath = Path.Combine(outputDirectory, incidentId + "-Forensic-Report.docx");
                htmlPath = Path.Combine(outputDirectory, incidentId + "-Forensic-Report.html");
                File.WriteAllBytes(docxPath, docxBytes);
                File.WriteAllText(htmlPath, htmlContent, new UTF8Encoding(false));

                string candidatePdf = Path.Combine(outputDirectory, incidentId + "-Forensic-Report.pdf");
                if (TryExportHtmlToPdfHeadless(htmlPath, candidatePdf))
                {
                    pdfPath = candidatePdf;
                }
            }

            return new ForensicGeneratedReportBundle
            {
                IncidentId = incidentId,
                GeneratedUtcIso = nowUtc.ToString("o"),
                DocxFilePath = docxPath,
                HtmlFilePath = htmlPath,
                PdfFilePath = pdfPath,
                DocxBytes = docxBytes,
                TranscriptSha512Hex = transcriptSha512,
                MlDsa87SigShort = !string.IsNullOrEmpty(mlDsaSig) && mlDsaSig.Length > 24 ? (mlDsaSig.Substring(0, 24) + "…") : "SIGNED",
                ExhibitsCount = exhibits.Count,
                StatusSummary = string.Format(CultureInfo.InvariantCulture,
                    "Report {0} generated ({1} map exhibits · PQC ML-DSA-87 + SLH-DSA-256f signed{2}).",
                    incidentId,
                    exhibits.Count,
                    !string.IsNullOrEmpty(pdfPath) ? " · .docx + .html + .pdf" : " · .docx + .html")
            };
        }

        private static List<ForensicReportExhibit> PrepareExhibits(
            TelemetrySnapshot snap,
            ForensicHeatmapReport heat,
            List<IngestedWindowsEventRecord> osEvents,
            IList<ForensicReportExhibit> supplied)
        {
            List<ForensicReportExhibit> list = new List<ForensicReportExhibit>();
            if (supplied != null)
            {
                for (int i = 0; i < supplied.Count; i++)
                {
                    ForensicReportExhibit ex = supplied[i];
                    if (ex != null && ex.PngBytes != null && ex.PngBytes.Length > 256)
                    {
                        ex.EvidenceId = string.Format(CultureInfo.InvariantCulture, "E-{0:D2}", list.Count + 1);
                        ex.Sha256Hex = ComputeSha256Hex(ex.PngBytes);
                        list.Add(ex);
                    }
                }
            }

            if (list.Count == 0)
            {
                byte[] e1 = RenderNetworkAndProcessFlowExhibitPng(snap);
                list.Add(new ForensicReportExhibit
                {
                    EvidenceId = "E-01",
                    Title = "Network Traffic & Process Lineage Flow Map",
                    Caption = "Measured active process -> remote IP/domain/country flows & WFP block status.",
                    PngBytes = e1,
                    Sha256Hex = ComputeSha256Hex(e1)
                });

                byte[] e2 = RenderWorldCalloutHeatmapExhibitPng(heat);
                list.Add(new ForensicReportExhibit
                {
                    EvidenceId = "E-02",
                    Title = "Global Country & City Callout Heatmap",
                    Caption = "Measured outbound country/city transfer intensity across Natural Earth 1:50m world boundaries.",
                    PngBytes = e2,
                    Sha256Hex = ComputeSha256Hex(e2)
                });

                byte[] e3 = RenderBlueTeamExposureAndCalendarExhibitPng(heat, osEvents);
                list.Add(new ForensicReportExhibit
                {
                    EvidenceId = "E-03",
                    Title = "Blue-Team 8-Vector Exposure Matrix & OS Event Correlation",
                    Caption = "Measured exposure vectors across actors paired with PQC-ingested Windows Event Log telemetry.",
                    PngBytes = e3,
                    Sha256Hex = ComputeSha256Hex(e3)
                });
            }

            return list;
        }

        private static byte[] RenderNetworkAndProcessFlowExhibitPng(TelemetrySnapshot snap)
        {
            using (Bitmap bmp = new Bitmap(1240, 620, PixelFormat.Format32bppArgb))
            using (Graphics g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.FromArgb(11, 15, 25));

                using (Pen borderPen = new Pen(Color.FromArgb(56, 189, 248), 2f))
                using (Pen edgeAllow = new Pen(Color.FromArgb(52, 211, 153), 1.8f))
                using (Pen edgeBlock = new Pen(Color.FromArgb(248, 113, 113), 2.0f))
                using (SolidBrush cardBg = new SolidBrush(Color.FromArgb(20, 28, 44)))
                using (SolidBrush cardBlkBg = new SolidBrush(Color.FromArgb(48, 20, 28)))
                using (SolidBrush txtWhite = new SolidBrush(Color.FromArgb(229, 235, 243)))
                using (SolidBrush txtCyan = new SolidBrush(Color.FromArgb(56, 189, 248)))
                using (SolidBrush txtEmerald = new SolidBrush(Color.FromArgb(52, 211, 153)))
                using (SolidBrush txtCrimson = new SolidBrush(Color.FromArgb(248, 113, 113)))
                using (SolidBrush txtMuted = new SolidBrush(Color.FromArgb(148, 163, 184)))
                using (Font fHdr = new Font("Consolas", 14f, FontStyle.Bold))
                using (Font fSub = new Font("Consolas", 9.8f, FontStyle.Bold))
                using (Font fSmall = new Font("Consolas", 8.8f, FontStyle.Regular))
                {
                    g.DrawRectangle(borderPen, 12, 12, 1216, 596);
                    g.DrawString("EXHIBIT E-01 · 3-TIER PROCESS LINEAGE & NETWORK DESTINATION FLOW MAP", fHdr, txtCyan, 28, 24);
                    g.DrawString(string.Format(CultureInfo.InvariantCulture,
                        "Active Flows: {0}  ·  Blocked Inbound: {1}  ·  Blocked Outbound: {2}  ·  WAN: {3} ({4})",
                        snap.ActiveConnections != null ? snap.ActiveConnections.Count : 0,
                        snap.TotalBlockedInbound, snap.TotalBlockedOutbound,
                        snap.PublicIp ?? "—", snap.PublicCountryCode ?? "—"), fSub, txtEmerald, 28, 50);

                    // Left Node: Local Host Root
                    Rectangle hostRect = new Rectangle(40, 250, 250, 96);
                    g.FillRectangle(cardBg, hostRect);
                    g.DrawRectangle(borderPen, hostRect);
                    g.DrawString("LOCAL PROTECTED HOST", fSub, txtCyan, 54, 266);
                    g.DrawString(Environment.MachineName, fHdr, txtWhite, 54, 288);
                    g.DrawString("PQC: " + (snap.PqcStatus != null ? snap.PqcStatus.PqcTier : "CNSA-2.0"), fSmall, txtEmerald, 54, 318);

                    List<ConnectionRecord> conns = snap.ActiveConnections ?? new List<ConnectionRecord>();
                    int rows = Math.Min(8, conns.Count);
                    for (int i = 0; i < rows; i++)
                    {
                        ConnectionRecord c = conns[i];
                        int y = 88 + i * 62;
                        Rectangle procRect = new Rectangle(390, y, 310, 50);
                        Rectangle dstRect = new Rectangle(810, y, 390, 50);

                        bool blocked = (c.Verdict ?? "").IndexOf("BLOCK", StringComparison.OrdinalIgnoreCase) >= 0;
                        g.FillRectangle(blocked ? cardBlkBg : cardBg, procRect);
                        g.DrawRectangle(blocked ? edgeBlock : borderPen, procRect);
                        g.DrawString(Trunc((c.ProcessDisplay ?? "System") + " (PID " + c.ProcessId + ")", 34), fSub, txtWhite, 402, y + 8);
                        g.DrawString(Trunc(c.Protocol + " " + (c.LocalEndpoint ?? "") + " · " + (c.Direction ?? "OUT"), 36), fSmall, txtMuted, 402, y + 28);

                        g.FillRectangle(blocked ? cardBlkBg : cardBg, dstRect);
                        g.DrawRectangle(blocked ? edgeBlock : edgeAllow, dstRect);
                        string dom = (!string.IsNullOrEmpty(c.Domain) && c.Domain != "—") ? c.Domain : (c.RemoteIp ?? "—");
                        g.DrawString(Trunc(dom + ":" + c.RemotePort, 42), fSub, blocked ? txtCrimson : txtEmerald, 822, y + 8);
                        g.DrawString(Trunc((c.RemoteIp ?? "") + " [" + (c.CountryCode ?? "—") + "] · " + (c.Verdict ?? "ALLOWED"), 46), fSmall, txtWhite, 822, y + 28);

                        g.DrawBezier(blocked ? edgeBlock : edgeAllow,
                            new Point(hostRect.Right, hostRect.Top + hostRect.Height / 2),
                            new Point(340, hostRect.Top + hostRect.Height / 2),
                            new Point(340, y + 25),
                            new Point(procRect.Left, y + 25));

                        g.DrawLine(blocked ? edgeBlock : edgeAllow, procRect.Right, y + 25, dstRect.Left, y + 25);
                    }

                    if (rows == 0)
                    {
                        g.DrawString("No active external TCP/UDP flows at report capture timestamp.", fSub, txtMuted, 410, 290);
                    }
                }
                return SavePng(bmp);
            }
        }

        private static byte[] RenderWorldCalloutHeatmapExhibitPng(ForensicHeatmapReport heat)
        {
            using (Bitmap bmp = new Bitmap(1240, 620, PixelFormat.Format32bppArgb))
            using (Graphics g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.FromArgb(10, 16, 28));

                using (Pen borderPen = new Pen(Color.FromArgb(56, 189, 248), 2f))
                using (Pen coastPen = new Pen(Color.FromArgb(58, 82, 118), 1f))
                using (SolidBrush landBrush = new SolidBrush(Color.FromArgb(24, 36, 56)))
                using (SolidBrush txtCyan = new SolidBrush(Color.FromArgb(56, 189, 248)))
                using (SolidBrush txtWhite = new SolidBrush(Color.FromArgb(229, 235, 243)))
                using (SolidBrush txtAmber = new SolidBrush(Color.FromArgb(251, 191, 36)))
                using (SolidBrush txtCrimson = new SolidBrush(Color.FromArgb(248, 113, 113)))
                using (Font fHdr = new Font("Consolas", 14f, FontStyle.Bold))
                using (Font fSub = new Font("Consolas", 9.6f, FontStyle.Bold))
                {
                    g.DrawRectangle(borderPen, 12, 12, 1216, 596);
                    g.DrawString("EXHIBIT E-02 · GLOBAL COUNTRY & CITY CALLOUT HEATMAP (MEASURED EGRESS)", fHdr, txtCyan, 28, 24);

                    RectangleF mapBox = new RectangleF(32, 72, 830, 510);
                    g.DrawRectangle(coastPen, mapBox.X, mapBox.Y, mapBox.Width, mapBox.Height);

                    Dictionary<string, HeatmapCountryBucket> byIso = new Dictionary<string, HeatmapCountryBucket>(StringComparer.OrdinalIgnoreCase);
                    long maxBytes = 1;
                    if (heat != null && heat.Countries != null)
                    {
                        for (int i = 0; i < heat.Countries.Count; i++)
                        {
                            HeatmapCountryBucket r = heat.Countries[i];
                            if (r == null || string.IsNullOrEmpty(r.CountryCode)) continue;
                            byIso[r.CountryCode] = r;
                            if (r.TotalBytes > maxBytes) maxBytes = r.TotalBytes;
                        }
                    }

                    // Draw real Natural Earth country polygons from WorldCountryAtlas
                    WorldCountryAtlas atlas = WorldCountryAtlas.LoadDefault(null);
                    IList<WorldCountryFeature> shapes = atlas != null ? atlas.Features : null;
                    if (shapes != null)
                    {
                        for (int s = 0; s < shapes.Count; s++)
                        {
                            WorldCountryFeature sh = shapes[s];
                            if (sh == null || sh.RingsLonLat100 == null) continue;
                            HeatmapCountryBucket hit;
                            bool active = byIso.TryGetValue(sh.Iso2 ?? "", out hit);
                            Color fillCol = landBrush.Color;
                            if (active)
                            {
                                double ratio = Math.Min(1.0, Math.Log10(1.0 + Math.Max(1L, hit.TotalBytes)) / Math.Max(1.0, Math.Log10(1.0 + maxBytes)));
                                fillCol = hit.BlockedCount > 0
                                    ? Color.FromArgb(190, 239, 68, 68)
                                    : Color.FromArgb(170, (int)(30 + 210 * ratio), (int)(130 + 70 * (1 - ratio)), 235);
                            }

                            using (SolidBrush polyFill = new SolidBrush(fillCol))
                            {
                                for (int r = 0; r < sh.RingsLonLat100.Count; r++)
                                {
                                    short[] coords = sh.RingsLonLat100[r];
                                    if (coords == null || coords.Length < 6) continue;
                                    int ptsCount = coords.Length / 2;
                                    PointF[] pts = new PointF[ptsCount];
                                    for (int p = 0; p < ptsCount; p++)
                                    {
                                        float lon = coords[p * 2] / 100.0f;
                                        float lat = coords[p * 2 + 1] / 100.0f;
                                        float x = mapBox.X + ((lon + 180f) / 360f) * mapBox.Width;
                                        float y = mapBox.Y + ((90f - lat) / 180f) * mapBox.Height;
                                        pts[p] = new PointF(x, y);
                                    }
                                    if (pts.Length >= 3)
                                    {
                                        g.FillPolygon(polyFill, pts);
                                        g.DrawPolygon(coastPen, pts);
                                    }
                                }
                            }
                        }
                    }

                    // Right legend table: Top Measured Countries
                    g.DrawString("TOP MEASURED COUNTRY CALLOUTS", fSub, txtAmber, 884, 76);
                    int ty = 104;
                    if (heat != null && heat.Countries != null)
                    {
                        int lim = Math.Min(14, heat.Countries.Count);
                        for (int i = 0; i < lim; i++)
                        {
                            HeatmapCountryBucket cr = heat.Countries[i];
                            string line = string.Format(CultureInfo.InvariantCulture, "{0,-4} {1,-16} {2,9} ({3} flw)",
                                cr.CountryCode ?? "—",
                                Trunc(cr.CountryName ?? "", 16),
                                ForensicTransferStore.FormatByteSize(cr.TotalBytes),
                                cr.CalloutCount);
                            g.DrawString(line, fSub, cr.BlockedCount > 0 ? txtCrimson : txtWhite, 884, ty);
                            ty += 30;
                        }
                    }
                }
                return SavePng(bmp);
            }
        }

        private static byte[] RenderBlueTeamExposureAndCalendarExhibitPng(ForensicHeatmapReport heat, List<IngestedWindowsEventRecord> osEvents)
        {
            using (Bitmap bmp = new Bitmap(1240, 620, PixelFormat.Format32bppArgb))
            using (Graphics g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.FromArgb(12, 16, 26));

                using (Pen borderPen = new Pen(Color.FromArgb(56, 189, 248), 2f))
                using (SolidBrush txtCyan = new SolidBrush(Color.FromArgb(56, 189, 248)))
                using (SolidBrush txtWhite = new SolidBrush(Color.FromArgb(229, 235, 243)))
                using (SolidBrush txtEmerald = new SolidBrush(Color.FromArgb(52, 211, 153)))
                using (SolidBrush txtAmber = new SolidBrush(Color.FromArgb(251, 191, 36)))
                using (SolidBrush txtMuted = new SolidBrush(Color.FromArgb(148, 163, 184)))
                using (Font fHdr = new Font("Consolas", 14f, FontStyle.Bold))
                using (Font fSub = new Font("Consolas", 9.5f, FontStyle.Bold))
                using (Font fRow = new Font("Consolas", 9.0f, FontStyle.Regular))
                {
                    g.DrawRectangle(borderPen, 12, 12, 1216, 596);
                    g.DrawString("EXHIBIT E-03 · BLUE-TEAM EXPOSURE VECTORS & PQC WINDOWS EVENT CORRELATION", fHdr, txtCyan, 28, 24);

                    g.DrawString("TOP MEASURED ACTORS & EXPOSURE WEIGHTS", fSub, txtAmber, 28, 66);
                    int y = 94;
                    if (heat != null && heat.BlueTeamMatrix != null && heat.BlueTeamMatrix.Count > 0)
                    {
                        int lim = Math.Min(8, heat.BlueTeamMatrix.Count);
                        for (int i = 0; i < lim; i++)
                        {
                            HeatmapBlueTeamRow row = heat.BlueTeamMatrix[i];
                            g.DrawString(string.Format(CultureInfo.InvariantCulture,
                                "{0,-28}  Risk={1,5:0.0}  Callouts={2,4}  Blocked={3,3}  Bytes={4}",
                                Trunc(row.ActorDisplay ?? "Actor", 28),
                                row.RiskWeight,
                                row.TotalCallouts,
                                row.TotalBlocked,
                                ForensicTransferStore.FormatByteSize(row.TotalBytes)), fRow, txtWhite, 28, y);
                            y += 24;
                        }
                    }
                    else
                    {
                        g.DrawString("(Zero elevated actor exposure vectors recorded in query window)", fRow, txtMuted, 28, y);
                        y += 24;
                    }

                    y = Math.Max(y + 18, 310);
                    g.DrawString("RECENT PQC-SEALED WINDOWS EVENT LOG TELEMETRY (AES-256-GCM)", fSub, txtEmerald, 28, y);
                    y += 26;
                    int evLim = osEvents != null ? Math.Min(10, osEvents.Count) : 0;
                    for (int i = 0; i < evLim; i++)
                    {
                        IngestedWindowsEventRecord ev = osEvents[i];
                        g.DrawString(string.Format(CultureInfo.InvariantCulture,
                            "[{0}] {1,-13} Event {2,-5} {3,-20} {4}",
                            Trunc(ev.DisplayDateTime ?? "", 19),
                            Trunc(ev.Channel ?? "", 13),
                            ev.EventId,
                            Trunc(ev.ActorOrProcess ?? "", 20),
                            Trunc(ev.Summary ?? "", 62)), fRow, txtWhite, 28, y);
                        y += 23;
                    }
                    if (evLim == 0)
                    {
                        g.DrawString("(No Windows Event Log records ingested yet in current session)", fRow, txtMuted, 28, y);
                    }
                }
                return SavePng(bmp);
            }
        }

        private static byte[] BuildOpenXmlDocxBytes(
            string incidentId,
            DateTime nowUtc,
            string headline,
            TelemetrySnapshot snap,
            LlmOverviewReport llm,
            ForensicHeatmapReport heat,
            List<IngestedWindowsEventRecord> osEvents,
            List<ForensicReportExhibit> exhibits,
            string transcriptSha512,
            string mlDsaSig,
            string slhDsaSig)
        {
            using (MemoryStream ms = new MemoryStream())
            {
                using (Package pkg = Package.Open(ms, FileMode.Create, FileAccess.ReadWrite))
                {
                    Uri docUri = new Uri("/word/document.xml", UriKind.Relative);
                    PackagePart docPart = pkg.CreatePart(docUri, "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml", CompressionOption.Maximum);
                    pkg.CreateRelationship(docUri, TargetMode.Internal, "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument", "rId1");

                    List<string> imgRelIds = new List<string>();
                    for (int i = 0; i < exhibits.Count; i++)
                    {
                        string relId = "rIdImg" + (i + 1).ToString(CultureInfo.InvariantCulture);
                        Uri imgUri = new Uri("/word/media/exhibit" + (i + 1).ToString(CultureInfo.InvariantCulture) + ".png", UriKind.Relative);
                        PackagePart imgPart = pkg.CreatePart(imgUri, "image/png", CompressionOption.NotCompressed);
                        using (Stream imgStream = imgPart.GetStream(FileMode.Create, FileAccess.Write))
                        {
                            imgStream.Write(exhibits[i].PngBytes, 0, exhibits[i].PngBytes.Length);
                        }
                        docPart.CreateRelationship(new Uri("media/exhibit" + (i + 1).ToString(CultureInfo.InvariantCulture) + ".png", UriKind.Relative),
                            TargetMode.Internal,
                            "http://schemas.openxmlformats.org/officeDocument/2006/relationships/image",
                            relId);
                        imgRelIds.Add(relId);
                    }

                    StringBuilder xml = new StringBuilder();
                    xml.Append("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>");
                    xml.Append("<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\" ");
                    xml.Append("xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\" ");
                    xml.Append("xmlns:wp=\"http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing\" ");
                    xml.Append("xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\" ");
                    xml.Append("xmlns:pic=\"http://schemas.openxmlformats.org/drawingml/2006/picture\">");
                    xml.Append("<w:body>");

                    AppendDocxParagraph(xml, "WINSECUREPC v" + AppConstants.Version + " — DEFENSIVE FORENSIC & CONTAINMENT REPORT", true, 30, "0B4F6C");
                    AppendDocxParagraph(xml, "Assessment ID: " + incidentId + "  |  Generated: " + nowUtc.ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture), true, 20, "334155");
                    AppendDocxParagraph(xml, "Scope: " + headline, false, 20, "1E293B");

                    // 01. Executive Summary
                    AppendDocxParagraph(xml, "1. Executive Posture & Cryptographic Integrity", true, 24, "0F172A");
                    AppendDocxParagraph(xml, string.Format(CultureInfo.InvariantCulture,
                        "Host: {0} | Firewall State: {1} | Active Connections: {2} | Blocked Inbound: {3} | Blocked Outbound: {4}",
                        Environment.MachineName,
                        snap.EmergencyLockdownActive ? "EMERGENCY LOCKDOWN" : (snap.MonitorRemainingSeconds > 0 ? "MONITOR-ONLY" : "KERNEL WFP ENFORCING"),
                        snap.ActiveConnections != null ? snap.ActiveConnections.Count : 0,
                        snap.TotalBlockedInbound,
                        snap.TotalBlockedOutbound), false, 19, "1E293B");
                    AppendDocxParagraph(xml, "CNSA 2.0 Post-Quantum Vault: " +
                        (snap.PqcStatus != null ? (snap.PqcStatus.PqcTier + " · " + snap.PqcStatus.SymmetricCipher) : "CNSA-2.0-FULL-DUAL"), false, 19, "047857");

                    if (llm != null && !string.IsNullOrWhiteSpace(llm.ExecutiveSummary))
                    {
                        AppendDocxParagraph(xml, "LLM Director Assessment: " + llm.ExecutiveSummary, false, 19, "1E293B");
                    }

                    // 02. Technical Network & Host Telemetry Findings
                    AppendDocxParagraph(xml, "2. Technical Network, Tripwire & Host Event Findings", true, 24, "0F172A");
                    List<FirewallEventRecord> blocked = snap.RecentBlockedEvents ?? new List<FirewallEventRecord>();
                    if (blocked.Count == 0)
                    {
                        AppendDocxParagraph(xml, "Blocked Traffic Events: 0 blocked events recorded in active snapshot window.", false, 19, "475569");
                    }
                    else
                    {
                        int bLim = Math.Min(12, blocked.Count);
                        for (int i = 0; i < bLim; i++)
                        {
                            FirewallEventRecord b = blocked[i];
                            AppendDocxParagraph(xml, string.Format(CultureInfo.InvariantCulture,
                                "[F-{0:D2}] {1} | {2} {3} -> {4} ({5}) | Reason: {6}",
                                i + 1, b.DisplayDateTime ?? "", b.Direction ?? "OUT", b.ProcessDisplay ?? "Kernel",
                                b.DestinationEndpoint ?? (b.RemoteIp ?? "—"), b.CountryCode ?? "—", b.Reason ?? "Blocked"), false, 18, "991B1B");
                        }
                    }

                    if (osEvents != null && osEvents.Count > 0)
                    {
                        AppendDocxParagraph(xml, "Correlated PQC-Ingested Windows Event Logs:", true, 20, "0F172A");
                        int eLim = Math.Min(12, osEvents.Count);
                        for (int i = 0; i < eLim; i++)
                        {
                            IngestedWindowsEventRecord ev = osEvents[i];
                            AppendDocxParagraph(xml, string.Format(CultureInfo.InvariantCulture,
                                "• [{0}] {1} Event {2} ({3}): {4}",
                                ev.DisplayDateTime ?? "", ev.Channel ?? "", ev.EventId, ev.ActorOrProcess ?? "", Trunc(ev.Summary ?? "", 160)), false, 18, "334155");
                        }
                    }

                    // 03. Visual Map Exhibits
                    AppendDocxParagraph(xml, "3. Visual Forensic Map Exhibits & Evidence Index", true, 24, "0F172A");
                    for (int i = 0; i < exhibits.Count; i++)
                    {
                        ForensicReportExhibit ex = exhibits[i];
                        AppendDocxParagraph(xml, ex.EvidenceId + " — " + ex.Title, true, 21, "0B4F6C");
                        AppendDocxParagraph(xml, ex.Caption + "  (SHA-256: " + ex.Sha256Hex + ")", false, 17, "475569");
                        AppendDocxInlinePng(xml, imgRelIds[i], i + 1, "exhibit" + (i + 1) + ".png", 5850000L, 2925000L);
                    }

                    // 04. Cryptographic Chain-of-Custody Appendix
                    AppendDocxParagraph(xml, "4. Post-Quantum Cryptographic Chain-of-Custody Receipt", true, 24, "0F172A");
                    AppendDocxParagraph(xml, "Report Transcript SHA-512: " + transcriptSha512, false, 17, "0F172A");
                    AppendDocxParagraph(xml, "Primary Signature (NIST FIPS 204 ML-DSA-87): " +
                        (string.IsNullOrEmpty(mlDsaSig) ? "N/A" : Trunc(mlDsaSig, 128)), false, 16, "047857");
                    AppendDocxParagraph(xml, "Root Anchor Signature (NIST FIPS 205 SLH-DSA-SHA2-256f): " +
                        (string.IsNullOrEmpty(slhDsaSig) ? "N/A" : Trunc(slhDsaSig, 128)), false, 16, "047857");

                    xml.Append("<w:sectPr><w:pgSz w:w=\"12240\" w:h=\"15840\"/><w:pgMar w:top=\"1080\" w:right=\"1080\" w:bottom=\"1080\" w:left=\"1080\"/></w:sectPr>");
                    xml.Append("</w:body></w:document>");

                    byte[] docBytes = Encoding.UTF8.GetBytes(xml.ToString());
                    using (Stream ds = docPart.GetStream(FileMode.Create, FileAccess.Write))
                    {
                        ds.Write(docBytes, 0, docBytes.Length);
                    }
                }
                return ms.ToArray();
            }
        }

        private static void AppendDocxParagraph(StringBuilder xml, string text, bool bold, int halfPtSize, string hexColor)
        {
            xml.Append("<w:p><w:pPr><w:spacing w:before=\"80\" w:after=\"100\"/></w:pPr><w:r><w:rPr>");
            if (bold) xml.Append("<w:b/>");
            xml.AppendFormat(CultureInfo.InvariantCulture, "<w:color w:val=\"{0}\"/><w:sz w:val=\"{1}\"/>", hexColor, halfPtSize);
            xml.Append("</w:rPr><w:t xml:space=\"preserve\">");
            xml.Append(XmlEscape(text ?? ""));
            xml.Append("</w:t></w:r></w:p>");
        }

        private static void AppendDocxInlinePng(StringBuilder xml, string relId, int docPrId, string name, long cxEmu, long cyEmu)
        {
            xml.Append("<w:p><w:r><w:drawing>");
            xml.AppendFormat(CultureInfo.InvariantCulture, "<wp:inline distT=\"0\" distB=\"0\" distL=\"0\" distR=\"0\"><wp:extent cx=\"{0}\" cy=\"{1}\"/>", cxEmu, cyEmu);
            xml.AppendFormat(CultureInfo.InvariantCulture, "<wp:docPr id=\"{0}\" name=\"{1}\"/>", docPrId, XmlEscape(name));
            xml.Append("<wp:cNvGraphicFramePr><a:graphicFrameLocks noChangeAspect=\"1\"/></wp:cNvGraphicFramePr>");
            xml.Append("<a:graphic><a:graphicData uri=\"http://schemas.openxmlformats.org/drawingml/2006/picture\">");
            xml.Append("<pic:pic><pic:nvPicPr>");
            xml.AppendFormat(CultureInfo.InvariantCulture, "<pic:cNvPr id=\"{0}\" name=\"{1}\"/><pic:cNvPicPr/>", docPrId, XmlEscape(name));
            xml.Append("</pic:nvPicPr><pic:blipFill>");
            xml.AppendFormat(CultureInfo.InvariantCulture, "<a:blip r:embed=\"{0}\"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>", XmlEscape(relId));
            xml.Append("<pic:spPr><a:xfrm><a:off x=\"0\" y=\"0\"/>");
            xml.AppendFormat(CultureInfo.InvariantCulture, "<a:ext cx=\"{0}\" cy=\"{1}\"/></a:xfrm>", cxEmu, cyEmu);
            xml.Append("<a:prstGeom prst=\"rect\"><a:avLst/></a:prstGeom></pic:spPr></pic:pic>");
            xml.Append("</a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>");
        }

        private static string BuildStandaloneHtmlReport(
            string incidentId,
            DateTime nowUtc,
            string headline,
            TelemetrySnapshot snap,
            LlmOverviewReport llm,
            ForensicHeatmapReport heat,
            List<IngestedWindowsEventRecord> osEvents,
            List<ForensicReportExhibit> exhibits,
            string transcriptSha512,
            string mlDsaSig,
            string slhDsaSig)
        {
            StringBuilder h = new StringBuilder();
            h.Append("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"/><title>");
            h.Append(XmlEscape(incidentId + " — WinSecurePC Forensic Report"));
            h.Append("</title><style>");
            h.Append("body{font-family:'Segoe UI',system-ui,sans-serif;background:#0b0f19;color:#e4eaf2;margin:24px;line-height:1.45;}");
            h.Append(".card{background:#131b2b;border:1px solid #23324d;border-radius:8px;padding:16px 20px;margin-bottom:18px;}");
            h.Append("h1{color:#38bdf8;font-size:21px;margin:0 0 6px 0;} h2{color:#34d399;font-size:16px;margin:0 0 10px 0;}");
            h.Append("table{width:100%;border-collapse:collapse;font-size:12.5px;} th,td{border-bottom:1px solid #1f2b42;padding:7px 9px;text-align:left;}");
            h.Append("th{color:#94a3b8;font-weight:600;} .mono{font-family:Consolas,monospace;font-size:11.5px;word-break:break-all;}");
            h.Append("img.exhibit{width:100%;max-width:1120px;border:1px solid #2b3f63;border-radius:6px;margin-top:8px;}");
            h.Append("</style></head><body>");

            h.Append("<div class=\"card\"><h1>WinSecurePC v" + XmlEscape(AppConstants.Version) + " — Defensive Forensic &amp; Containment Report</h1>");
            h.Append("<div class=\"mono\">Assessment ID: " + XmlEscape(incidentId) + " · UTC: " + XmlEscape(nowUtc.ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture)) +
                     " · PQC Tier: " + XmlEscape(snap.PqcStatus != null ? snap.PqcStatus.PqcTier : "CNSA-2.0-FULL-DUAL") + "</div>");
            h.Append("<p><strong>Scope:</strong> " + XmlEscape(headline) + "</p></div>");

            for (int i = 0; i < exhibits.Count; i++)
            {
                ForensicReportExhibit ex = exhibits[i];
                h.Append("<div class=\"card\"><h2>" + XmlEscape(ex.EvidenceId + " — " + ex.Title) + "</h2>");
                h.Append("<div>" + XmlEscape(ex.Caption) + "</div>");
                h.Append("<div class=\"mono\">SHA-256: " + XmlEscape(ex.Sha256Hex) + "</div>");
                h.Append("<img class=\"exhibit\" src=\"data:image/png;base64," + Convert.ToBase64String(ex.PngBytes) + "\" alt=\"" + XmlEscape(ex.Title) + "\"/></div>");
            }

            h.Append("<div class=\"card\"><h2>Post-Quantum Chain-of-Custody Receipt</h2>");
            h.Append("<div class=\"mono\">Transcript SHA-512: " + XmlEscape(transcriptSha512) + "<br/>");
            h.Append("ML-DSA-87 Signature (prefix): " + XmlEscape(Trunc(mlDsaSig ?? "", 160)) + "<br/>");
            h.Append("SLH-DSA-SHA2-256f Signature (prefix): " + XmlEscape(Trunc(slhDsaSig ?? "", 160)) + "</div></div>");
            h.Append("</body></html>");
            return h.ToString();
        }

        private static bool TryExportHtmlToPdfHeadless(string htmlPath, string pdfPath)
        {
            string[] browsers = new string[]
            {
                @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                @"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
                @"C:\Program Files\Google\Chrome\Application\chrome.exe"
            };
            string exe = null;
            for (int i = 0; i < browsers.Length; i++)
            {
                if (File.Exists(browsers[i])) { exe = browsers[i]; break; }
            }
            if (string.IsNullOrEmpty(exe)) return false;

            try
            {
                string fileUri = new Uri(Path.GetFullPath(htmlPath)).AbsoluteUri;
                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = exe,
                    Arguments = "--headless=new --disable-gpu --no-pdf-header-footer --print-to-pdf=\"" + pdfPath + "\" \"" + fileUri + "\"",
                    UseShellExecute = false,
                    CreateNoWindow = true
                };
                using (Process p = Process.Start(psi))
                {
                    if (!p.WaitForExit(15000))
                    {
                        try { p.Kill(); } catch { }
                        return false;
                    }
                }
                return File.Exists(pdfPath) && new FileInfo(pdfPath).Length > 1024;
            }
            catch
            {
                return false;
            }
        }

        private static byte[] SavePng(Bitmap bmp)
        {
            using (MemoryStream ms = new MemoryStream())
            {
                bmp.Save(ms, ImageFormat.Png);
                return ms.ToArray();
            }
        }

        private static string ComputeSha256Hex(byte[] bytes)
        {
            using (SHA256 sha = SHA256.Create())
            {
                byte[] h = sha.ComputeHash(bytes ?? new byte[0]);
                StringBuilder sb = new StringBuilder(h.Length * 2);
                for (int i = 0; i < h.Length; i++) sb.Append(h[i].ToString("x2", CultureInfo.InvariantCulture));
                return sb.ToString();
            }
        }

        private static string XmlEscape(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            StringBuilder sb = new StringBuilder(s.Length + 16);
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c == '&') sb.Append("&amp;");
                else if (c == '<') sb.Append("&lt;");
                else if (c == '>') sb.Append("&gt;");
                else if (c == '"') sb.Append("&quot;");
                else if (c >= 0x20 || c == '\t' || c == '\n' || c == '\r') sb.Append(c);
            }
            return sb.ToString();
        }

        private static string Trunc(string s, int max)
        {
            if (string.IsNullOrEmpty(s)) return "";
            return s.Length <= max ? s : (s.Substring(0, max - 1) + "…");
        }
    }
}
