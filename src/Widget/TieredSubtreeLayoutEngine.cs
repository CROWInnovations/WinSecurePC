using System;
using System.Collections.Generic;
using System.Globalization;
using System.Windows;
using System.Windows.Media;

namespace WinSecurePC.Widget
{
    internal sealed class TieredLayoutSpacingConfig
    {
        public double MinVerticalSiblingGap = 40.0;
        public double MinUnrelatedGroupGap = 100.0;
        public double MinHorizontalTierGap = 100.0;
        public double MinSubcolumnGap = 60.0;
        public double MinConnectionClearance = 20.0;
        public double MinCanvasPadding = 40.0;
    }

    internal sealed class TieredLayoutNodeInput
    {
        public string Id;
        public int LogicalTier;
        public string Kind;
        public string AffinityKey;
        public Size MeasuredSize;
        public bool IsTerminalSideArtifactCandidate;
        public int OriginalOrder;
    }

    internal sealed class TieredLayoutEdgeInput
    {
        public int EdgeIndex;
        public string FromId;
        public string ToId;
        public string Label;
        public bool IsSpine;
        public bool IsBlocked;
    }

    internal sealed class TieredRoutedEdgeOutput
    {
        public int EdgeIndex;
        public PathGeometry Geometry;
        public Point ArrowTip;
        public Vector ArrowDirection;
        public Point LabelCenter;
        public Rect LabelBox;
        public Point[] SampledPoints;
        public bool IsSecondaryRelationship;
    }

    public sealed class TieredLayoutValidationResult
    {
        public int NodeCount;
        public int EdgeCount;
        public int OverlappingNodePairs;
        public int EdgesThroughUnrelatedNodes;
        public int OverlappingLabelPairs;
        public int LabelsOverlappingNodes;
        public int InterleavedSiblingGroupViolations;
        public int EdgeCrossingCount;
        public List<string> ViolationDetails = new List<string>();

        public bool IsCleanPass
        {
            get
            {
                return OverlappingNodePairs == 0 &&
                       EdgesThroughUnrelatedNodes == 0 &&
                       OverlappingLabelPairs == 0 &&
                       LabelsOverlappingNodes == 0 &&
                       InterleavedSiblingGroupViolations == 0;
            }
        }
    }

    internal sealed class TieredSubtreeIncrementalState
    {
        public string ScopeKey = "";
        public string LastTopologySignature = "";
        public readonly Dictionary<string, int> StableNodeOrderRank = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        public readonly Dictionary<string, string> LastPrimaryParentByNode = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        public readonly Dictionary<string, Rect> LastComputedNodeRects = new Dictionary<string, Rect>(StringComparer.OrdinalIgnoreCase);

        public void Reset()
        {
            LastTopologySignature = "";
            StableNodeOrderRank.Clear();
            LastPrimaryParentByNode.Clear();
            LastComputedNodeRects.Clear();
        }
    }

    internal sealed class TieredSubtreeLayoutOutput
    {
        public readonly Dictionary<string, Rect> NodeRects = new Dictionary<string, Rect>(StringComparer.OrdinalIgnoreCase);
        public readonly Dictionary<string, string> PrimaryParentByNode = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        public readonly HashSet<int> SecondaryEdgeIndices = new HashSet<int>();
        public readonly List<Tuple<double, double, double, string>> TierBanners = new List<Tuple<double, double, double, string>>();
    }

    /// <summary>
    /// Deterministic, hierarchical, recursive subtree-aware layout & obstacle-avoiding Bézier routing engine
    /// for WinSecurePC Tiered Flow maps (Process/Browser Forensics & Local System Access Topology).
    /// Calculates space from leaves inward while rendering causal relationships cleanly left-to-right.
    /// </summary>
    internal static class TieredSubtreeLayoutEngine
    {
        private sealed class InternalNode
        {
            public TieredLayoutNodeInput Source;
            public string Id;
            public int ActiveTierIndex;
            public int IntraTierSubcol;
            public double Width;
            public double Height;

            public InternalNode PrimaryParent;
            public readonly List<InternalNode> AllPrimaryChildren = new List<InternalNode>();
            public readonly List<InternalNode> SideArtifactChildren = new List<InternalNode>();
            public readonly List<InternalNode> BranchChildren = new List<InternalNode>();

            // Populated when BranchChildren are packed as a multi-subcolumn leaf block under this single parent
            public bool UsesPackedLeafSubcolumns;
            public List<List<InternalNode>> PackedLeafLanes;
            public int PackedSubcolStartOffset;
            public double PackedBlockHeight;
            public double PackedLaneVGap;

            public double SubtreeHeight;
            public double AllocatedTopY;
            public double FinalX;
            public double FinalY;
            public int GlobalPostOrderRank;

            public double CenterY { get { return FinalY + (Height * 0.5); } }
        }

        public static TieredSubtreeLayoutOutput ComputeLayout(
            IList<TieredLayoutNodeInput> rawNodes,
            IList<TieredLayoutEdgeInput> rawEdges,
            string[] tierBaseTitles,
            TieredLayoutSpacingConfig spacingOptional,
            Size explicitSpreadWorldSpan,
            TieredSubtreeIncrementalState incrementalState,
            string scopeKey)
        {
            TieredLayoutSpacingConfig cfg = spacingOptional ?? new TieredLayoutSpacingConfig();
            TieredSubtreeLayoutOutput output = new TieredSubtreeLayoutOutput();
            if (rawNodes == null || rawNodes.Count == 0) return output;

            if (incrementalState != null && !string.Equals(incrementalState.ScopeKey, scopeKey ?? "", StringComparison.OrdinalIgnoreCase))
            {
                incrementalState.Reset();
                incrementalState.ScopeKey = scopeKey ?? "";
            }

            // =========================================================================
            // 1. BUILD RELATIONSHIP GRAPH & COMPACT ACTIVE LOGICAL TIERS (UP TO 5..6)
            // =========================================================================
            SortedDictionary<int, List<TieredLayoutNodeInput>> byRawTier = new SortedDictionary<int, List<TieredLayoutNodeInput>>();
            for (int i = 0; i < rawNodes.Count; i++)
            {
                TieredLayoutNodeInput ni = rawNodes[i];
                if (ni == null || string.IsNullOrEmpty(ni.Id)) continue;
                int t = Math.Max(0, ni.LogicalTier);
                List<TieredLayoutNodeInput> list;
                if (!byRawTier.TryGetValue(t, out list))
                {
                    list = new List<TieredLayoutNodeInput>();
                    byRawTier[t] = list;
                }
                list.Add(ni);
            }
            if (byRawTier.Count == 0) return output;

            List<int> activeRawTiers = new List<int>(byRawTier.Keys);
            Dictionary<int, int> rawToActiveTier = new Dictionary<int, int>();
            for (int t = 0; t < activeRawTiers.Count; t++)
            {
                rawToActiveTier[activeRawTiers[t]] = t;
            }
            int tierCount = activeRawTiers.Count;

            Dictionary<string, InternalNode> nodeMap = new Dictionary<string, InternalNode>(StringComparer.OrdinalIgnoreCase);
            List<InternalNode> allNodes = new List<InternalNode>(rawNodes.Count);
            for (int i = 0; i < rawNodes.Count; i++)
            {
                TieredLayoutNodeInput ni = rawNodes[i];
                if (ni == null || string.IsNullOrEmpty(ni.Id) || nodeMap.ContainsKey(ni.Id)) continue;
                InternalNode n = new InternalNode
                {
                    Source = ni,
                    Id = ni.Id,
                    ActiveTierIndex = rawToActiveTier[Math.Max(0, ni.LogicalTier)],
                    IntraTierSubcol = 0,
                    Width = Math.Max(140.0, ni.MeasuredSize.Width),
                    Height = Math.Max(28.0, ni.MeasuredSize.Height)
                };
                nodeMap[n.Id] = n;
                allNodes.Add(n);
            }

            List<TieredLayoutEdgeInput> validEdges = new List<TieredLayoutEdgeInput>();
            Dictionary<string, List<TieredLayoutEdgeInput>> incomingByNode = new Dictionary<string, List<TieredLayoutEdgeInput>>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, List<TieredLayoutEdgeInput>> outgoingByNode = new Dictionary<string, List<TieredLayoutEdgeInput>>(StringComparer.OrdinalIgnoreCase);
            foreach (InternalNode n in allNodes)
            {
                incomingByNode[n.Id] = new List<TieredLayoutEdgeInput>();
                outgoingByNode[n.Id] = new List<TieredLayoutEdgeInput>();
            }

            if (rawEdges != null)
            {
                for (int i = 0; i < rawEdges.Count; i++)
                {
                    TieredLayoutEdgeInput e = rawEdges[i];
                    if (e == null || string.IsNullOrEmpty(e.FromId) || string.IsNullOrEmpty(e.ToId)) continue;
                    if (string.Equals(e.FromId, e.ToId, StringComparison.OrdinalIgnoreCase)) continue;
                    if (!nodeMap.ContainsKey(e.FromId) || !nodeMap.ContainsKey(e.ToId)) continue;
                    validEdges.Add(e);
                    incomingByNode[e.ToId].Add(e);
                    outgoingByNode[e.FromId].Add(e);
                }
            }

            // =========================================================================
            // 2. IDENTIFY ROOTS, PRIMARY PARENTS, CHILDREN & SHARED RELATIONSHIPS
            // =========================================================================
            // Deterministic primary-parent selection:
            //   1) Forward tier edge (parent.ActiveTierIndex < child.ActiveTierIndex)
            //   2) Same-tier causal parent edge (parent.ActiveTierIndex == child.ActiveTierIndex && parentOrder < childOrder)
            //   3) Smallest positive tier jump (keeps immediate parent->child chains intact)
            //   4) Spine / incremental previous parent / deterministic OriginalOrder tie-breaker
            // Cycle guard ensures the primary layout forest is strictly acyclic (DAG -> Tree forest).
            List<InternalNode> tierSortedNodes = new List<InternalNode>(allNodes);
            tierSortedNodes.Sort(delegate(InternalNode a, InternalNode b)
            {
                int tc = a.ActiveTierIndex.CompareTo(b.ActiveTierIndex);
                if (tc != 0) return tc;
                int oc = a.Source.OriginalOrder.CompareTo(b.Source.OriginalOrder);
                return oc != 0 ? oc : string.Compare(a.Id, b.Id, StringComparison.OrdinalIgnoreCase);
            });

            for (int ni = 0; ni < tierSortedNodes.Count; ni++)
            {
                InternalNode child = tierSortedNodes[ni];
                List<TieredLayoutEdgeInput> inc = incomingByNode[child.Id];
                if (inc.Count == 0) continue;

                string prevParId = null;
                if (incrementalState != null)
                {
                    incrementalState.LastPrimaryParentByNode.TryGetValue(child.Id, out prevParId);
                }

                TieredLayoutEdgeInput bestEdge = null;
                double bestScore = double.NegativeInfinity;

                for (int ei = 0; ei < inc.Count; ei++)
                {
                    TieredLayoutEdgeInput candE = inc[ei];
                    InternalNode candPar = nodeMap[candE.FromId];
                    if (WouldCreatePrimaryCycle(candPar, child)) continue;

                    int tierDelta = child.ActiveTierIndex - candPar.ActiveTierIndex;
                    double score = 0.0;
                    if (tierDelta > 0)
                    {
                        // Strongly prefer closest upstream tier (tierDelta == 1 beats skip-tier jumps)
                        score += 10000.0 - (tierDelta * 350.0);
                    }
                    else if (tierDelta == 0)
                    {
                        score += 5000.0;
                        if (candPar.Source.OriginalOrder < child.Source.OriginalOrder) score += 600.0;
                    }
                    else
                    {
                        // Backward edge: avoid choosing as primary parent unless zero forward/same-tier parents exist
                        score -= 10000.0 + (Math.Abs(tierDelta) * 500.0);
                    }

                    if (candE.IsSpine) score += 220.0;
                    if (!string.IsNullOrEmpty(prevParId) && string.Equals(candPar.Id, prevParId, StringComparison.OrdinalIgnoreCase))
                    {
                        score += 180.0;
                    }
                    // Deterministic tie-breaker preferring earlier-declared upstream parent
                    score -= candPar.Source.OriginalOrder * 0.01;

                    if (score > bestScore)
                    {
                        bestScore = score;
                        bestEdge = candE;
                    }
                }

                if (bestEdge != null && bestScore > -5000.0)
                {
                    InternalNode par = nodeMap[bestEdge.FromId];
                    child.PrimaryParent = par;
                    par.AllPrimaryChildren.Add(child);
                    output.PrimaryParentByNode[child.Id] = par.Id;

                    for (int ei = 0; ei < inc.Count; ei++)
                    {
                        if (!ReferenceEquals(inc[ei], bestEdge))
                        {
                            output.SecondaryEdgeIndices.Add(inc[ei].EdgeIndex);
                        }
                    }
                }
                else
                {
                    for (int ei = 0; ei < inc.Count; ei++)
                    {
                        output.SecondaryEdgeIndices.Add(inc[ei].EdgeIndex);
                    }
                }
            }

            List<InternalNode> roots = new List<InternalNode>();
            for (int i = 0; i < tierSortedNodes.Count; i++)
            {
                if (tierSortedNodes[i].PrimaryParent == null)
                {
                    roots.Add(tierSortedNodes[i]);
                }
            }

            // Assign intra-tier subcolumn depth whenever a primary child resides in the SAME logical tier as its parent
            // (e.g., Browser Profile [Tier 3, Subcol 0] -> Visited Website [Tier 3, Subcol 1]) so relationships always flow left-to-right!
            for (int r = 0; r < roots.Count; r++)
            {
                AssignIntraTierChainSubcolumnsDfs(roots[r]);
            }

            // =========================================================================
            // 3. DETERMINE SIBLING & SUBTREE ORDERING + CROSSING MINIMIZATION
            // =========================================================================
            // Order roots deterministically (preserving incremental rank when live-updating)
            roots.Sort(delegate(InternalNode a, InternalNode b)
            {
                int tc = a.ActiveTierIndex.CompareTo(b.ActiveTierIndex);
                if (tc != 0) return tc;
                int ra = GetIncrementalRankOrDefault(incrementalState, a.Id, a.Source.OriginalOrder);
                int rb = GetIncrementalRankOrDefault(incrementalState, b.Id, b.Source.OriginalOrder);
                int rc = ra.CompareTo(rb);
                return rc != 0 ? rc : string.Compare(a.Id, b.Id, StringComparison.OrdinalIgnoreCase);
            });

            // Partition each parent's immediate children into SideArtifactChildren (optional upper local leaf artifacts
            // when the parent also has deeper downstream network branches) vs BranchChildren, and sort contiguously.
            for (int r = 0; r < roots.Count; r++)
            {
                PartitionAndOrderSubtreeChildrenDfs(roots[r], outgoingByNode, nodeMap, incrementalState);
            }

            // Second-pass barycentric/median refinement WITHIN each parent's BranchChildren based on secondary relationships
            // (strictly preserving parent-centric sibling contiguity — never mixing children across different parents!).
            Dictionary<string, double> prelimOrderRank = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
            int rankCursor = 0;
            for (int r = 0; r < roots.Count; r++)
            {
                SeedPreliminaryVerticalRankDfs(roots[r], prelimOrderRank, ref rankCursor);
            }
            for (int pass = 0; pass < 2; pass++)
            {
                for (int r = 0; r < roots.Count; r++)
                {
                    RefineSiblingOrderBySecondaryMediansDfs(roots[r], incomingByNode, outgoingByNode, prelimOrderRank, incrementalState);
                }
                rankCursor = 0;
                for (int r = 0; r < roots.Count; r++)
                {
                    SeedPreliminaryVerticalRankDfs(roots[r], prelimOrderRank, ref rankCursor);
                }
            }

            // =========================================================================
            // 4. RECURSIVE SUBTREE BOUNDING BOXES (LEAVES INWARD -> ROOTS)
            // =========================================================================
            bool hasExplicitSpread = !explicitSpreadWorldSpan.IsEmpty && explicitSpreadWorldSpan.Width > 120.0;
            double spreadScaleY = hasExplicitSpread
                ? WidgetTheme.ClampSafe(explicitSpreadWorldSpan.Height / 900.0, 1.0, 2.2)
                : 1.0;

            double effSiblingGap = Math.Round(Math.Max(40.0, cfg.MinVerticalSiblingGap) * spreadScaleY);
            double effGroupGap = Math.Round(Math.Max(100.0, cfg.MinUnrelatedGroupGap) * spreadScaleY);

            int postRank = 0;
            for (int r = 0; r < roots.Count; r++)
            {
                ComputeRecursiveSubtreeSpaceBottomUp(roots[r], effSiblingGap, effGroupGap, ref postRank);
            }

            // =========================================================================
            // 5. ASSIGN DYNAMIC TIER & SUBCOLUMN HORIZONTAL COORDINATES
            // =========================================================================
            // Discover how many subcolumns exist in each active logical tier and the max card width in each (tier, subcol)
            int[] tierSubcolCount = new int[tierCount];
            for (int t = 0; t < tierCount; t++) tierSubcolCount[t] = 1;

            for (int i = 0; i < allNodes.Count; i++)
            {
                InternalNode n = allNodes[i];
                int need = n.IntraTierSubcol + 1;
                if (need > tierSubcolCount[n.ActiveTierIndex])
                {
                    tierSubcolCount[n.ActiveTierIndex] = need;
                }
            }

            double[][] subcolMaxWidths = new double[tierCount][];
            for (int t = 0; t < tierCount; t++)
            {
                subcolMaxWidths[t] = new double[tierSubcolCount[t]];
                for (int s = 0; s < tierSubcolCount[t]; s++) subcolMaxWidths[t][s] = 180.0;
            }
            for (int i = 0; i < allNodes.Count; i++)
            {
                InternalNode n = allNodes[i];
                if (n.Width > subcolMaxWidths[n.ActiveTierIndex][n.IntraTierSubcol])
                {
                    subcolMaxWidths[n.ActiveTierIndex][n.IntraTierSubcol] = n.Width;
                }
            }

            // Measure max edge-label width bridging intra-tier subcolumns vs cross-tier gaps so spacing adapts dynamically!
            double[][] intraSubcolGap = new double[tierCount][];
            for (int t = 0; t < tierCount; t++)
            {
                int scCnt = tierSubcolCount[t];
                intraSubcolGap[t] = new double[Math.Max(1, scCnt)];
                for (int s = 0; s < scCnt - 1; s++)
                {
                    intraSubcolGap[t][s] = Math.Max(60.0, cfg.MinSubcolumnGap);
                }
            }

            double[] interTierGap = new double[Math.Max(1, tierCount)];
            int[] interTierEdgeDensity = new int[Math.Max(1, tierCount)];
            for (int t = 0; t < tierCount - 1; t++)
            {
                interTierGap[t] = Math.Max(100.0, cfg.MinHorizontalTierGap);
            }

            for (int ei = 0; ei < validEdges.Count; ei++)
            {
                TieredLayoutEdgeInput e = validEdges[ei];
                InternalNode fn = nodeMap[e.FromId];
                InternalNode tn = nodeMap[e.ToId];
                double lblW = EstimateEdgeLabelPillWidth(e.Label);

                if (fn.ActiveTierIndex == tn.ActiveTierIndex && tn.IntraTierSubcol > fn.IntraTierSubcol)
                {
                    int gapSlot = fn.IntraTierSubcol;
                    double neededSubGap = Math.Max(cfg.MinSubcolumnGap, lblW + 38.0);
                    if (neededSubGap > intraSubcolGap[fn.ActiveTierIndex][gapSlot])
                    {
                        intraSubcolGap[fn.ActiveTierIndex][gapSlot] = neededSubGap;
                    }
                }
                else if (tn.ActiveTierIndex > fn.ActiveTierIndex)
                {
                    int gapTier = fn.ActiveTierIndex;
                    interTierEdgeDensity[gapTier]++;
                    double neededTierGap = Math.Max(cfg.MinHorizontalTierGap, lblW + 46.0);
                    if (neededTierGap > interTierGap[gapTier])
                    {
                        interTierGap[gapTier] = neededTierGap;
                    }
                }
            }

            for (int t = 0; t < tierCount - 1; t++)
            {
                // Add extra routing breathing room when many edges fan across a tier boundary
                double densityBonus = Math.Min(90.0, Math.Max(0, interTierEdgeDensity[t] - 2) * 8.0);
                interTierGap[t] = Math.Round(interTierGap[t] + densityBonus);
            }

            if (hasExplicitSpread && tierCount > 1)
            {
                double baseContentW = 0.0;
                for (int t = 0; t < tierCount; t++)
                {
                    for (int s = 0; s < tierSubcolCount[t]; s++) baseContentW += subcolMaxWidths[t][s];
                    for (int s = 0; s < tierSubcolCount[t] - 1; s++) baseContentW += intraSubcolGap[t][s];
                    if (t < tierCount - 1) baseContentW += interTierGap[t];
                }
                double extraW = explicitSpreadWorldSpan.Width - (baseContentW + (cfg.MinCanvasPadding * 2.0));
                if (extraW > 20.0)
                {
                    double addPerTier = Math.Round(extraW / (tierCount - 1));
                    for (int t = 0; t < tierCount - 1; t++) interTierGap[t] += addPerTier;
                }
            }

            double[][] subcolStartX = new double[tierCount][];
            double[] tierLeftX = new double[tierCount];
            double[] tierRightX = new double[tierCount];
            double cursorX = Math.Max(40.0, cfg.MinCanvasPadding);

            for (int t = 0; t < tierCount; t++)
            {
                tierLeftX[t] = cursorX;
                int scCnt = tierSubcolCount[t];
                subcolStartX[t] = new double[scCnt];
                for (int s = 0; s < scCnt; s++)
                {
                    subcolStartX[t][s] = cursorX;
                    cursorX += subcolMaxWidths[t][s];
                    if (s < scCnt - 1) cursorX += intraSubcolGap[t][s];
                }
                tierRightX[t] = cursorX;
                if (t < tierCount - 1) cursorX += interTierGap[t];
            }

            // =========================================================================
            // 6. TOP-DOWN SUBTREE VERTICAL PLACEMENT & PARENT-CENTRIC ALIGNMENT
            // =========================================================================
            // Top canvas padding reserves >= 56px so Tier header banners at Y=8 have >= 20px clearance above cards
            double cursorY = Math.Max(58.0, cfg.MinCanvasPadding + 18.0);
            for (int r = 0; r < roots.Count; r++)
            {
                InternalNode root = roots[r];
                PositionSubtreeTopDown(root, cursorY, subcolStartX, subcolMaxWidths, tierCount, effSiblingGap, effGroupGap);
                cursorY += root.SubtreeHeight + effGroupGap;
            }

            // =========================================================================
            // 7. RESOLVE ANY RESIDUAL COLLISIONS WITHIN EACH (TIER, SUBCOLUMN) LANE
            // =========================================================================
            ResolveIntraSubcolumnVerticalClearance(allNodes, tierCount, tierSubcolCount, effSiblingGap, Math.Max(58.0, cfg.MinCanvasPadding + 18.0));

            // Export final rounded rects
            for (int i = 0; i < allNodes.Count; i++)
            {
                InternalNode n = allNodes[i];
                output.NodeRects[n.Id] = new Rect(
                    Math.Round(n.FinalX),
                    Math.Round(n.FinalY),
                    Math.Round(n.Width),
                    Math.Round(n.Height));
            }

            // Build Tier header banners spanning actual placed cards in each logical tier
            for (int t = 0; t < tierCount; t++)
            {
                int rawTier = activeRawTiers[t];
                string baseLbl = (tierBaseTitles != null && rawTier >= 0 && rawTier < tierBaseTitles.Length)
                    ? tierBaseTitles[rawTier]
                    : ("STAGE " + (t + 1));
                string hdrTitle = string.Format(CultureInfo.InvariantCulture, "TIER {0} · {1}", t + 1, baseLbl);

                double minL = double.MaxValue;
                double maxR = double.MinValue;
                for (int i = 0; i < allNodes.Count; i++)
                {
                    if (allNodes[i].ActiveTierIndex != t) continue;
                    Rect nr = output.NodeRects[allNodes[i].Id];
                    if (nr.Left < minL) minL = nr.Left;
                    if (nr.Right > maxR) maxR = nr.Right;
                }
                if (minL >= maxR)
                {
                    minL = tierLeftX[t];
                    maxR = tierRightX[t];
                }
                double spanW = (maxR - minL) + 12.0;
                double minTxtW = (hdrTitle.Length * 8.6) + 24.0;
                double bannerW = Math.Round(Math.Max(150.0, Math.Max(spanW, minTxtW)));
                double bannerX = Math.Round(((minL + maxR) * 0.5) - (bannerW * 0.5));
                output.TierBanners.Add(Tuple.Create(bannerX, 8.0, bannerW, hdrTitle));
            }

            // Update incremental layout memory so subsequent live syncs keep branches stable without shuffling
            if (incrementalState != null)
            {
                List<InternalNode> finalByY = new List<InternalNode>(allNodes);
                finalByY.Sort(delegate(InternalNode a, InternalNode b)
                {
                    int yc = a.FinalY.CompareTo(b.FinalY);
                    if (yc != 0) return yc;
                    int xc = a.FinalX.CompareTo(b.FinalX);
                    return xc != 0 ? xc : string.Compare(a.Id, b.Id, StringComparison.OrdinalIgnoreCase);
                });
                incrementalState.StableNodeOrderRank.Clear();
                incrementalState.LastPrimaryParentByNode.Clear();
                incrementalState.LastComputedNodeRects.Clear();
                for (int i = 0; i < finalByY.Count; i++)
                {
                    InternalNode fn = finalByY[i];
                    incrementalState.StableNodeOrderRank[fn.Id] = i;
                    incrementalState.LastComputedNodeRects[fn.Id] = output.NodeRects[fn.Id];
                    if (fn.PrimaryParent != null)
                    {
                        incrementalState.LastPrimaryParentByNode[fn.Id] = fn.PrimaryParent.Id;
                    }
                }
            }

            return output;
        }

        private static bool WouldCreatePrimaryCycle(InternalNode candidateParent, InternalNode child)
        {
            InternalNode cur = candidateParent;
            int guard = 0;
            while (cur != null && guard++ < 2048)
            {
                if (ReferenceEquals(cur, child)) return true;
                cur = cur.PrimaryParent;
            }
            return false;
        }

        private static int GetIncrementalRankOrDefault(TieredSubtreeIncrementalState state, string nodeId, int fallback)
        {
            int r;
            if (state != null && !string.IsNullOrEmpty(nodeId) && state.StableNodeOrderRank.TryGetValue(nodeId, out r))
            {
                return r;
            }
            return 100000 + fallback;
        }

        private static void AssignIntraTierChainSubcolumnsDfs(InternalNode node)
        {
            for (int i = 0; i < node.AllPrimaryChildren.Count; i++)
            {
                InternalNode ch = node.AllPrimaryChildren[i];
                if (ch.ActiveTierIndex == node.ActiveTierIndex)
                {
                    ch.IntraTierSubcol = Math.Max(ch.IntraTierSubcol, node.IntraTierSubcol + 1);
                }
                AssignIntraTierChainSubcolumnsDfs(ch);
            }
        }

        private static bool HasAnyDownstreamForwardTarget(
            InternalNode node,
            Dictionary<string, List<TieredLayoutEdgeInput>> outgoingByNode,
            Dictionary<string, InternalNode> nodeMap)
        {
            if (node.AllPrimaryChildren.Count > 0) return true;
            List<TieredLayoutEdgeInput> outs;
            if (outgoingByNode.TryGetValue(node.Id, out outs))
            {
                for (int i = 0; i < outs.Count; i++)
                {
                    InternalNode tgt = nodeMap[outs[i].ToId];
                    if (tgt.ActiveTierIndex > node.ActiveTierIndex) return true;
                }
            }
            return false;
        }

        private static int ComputeMaxDescendantTierDfs(InternalNode node)
        {
            int maxT = node.ActiveTierIndex;
            for (int i = 0; i < node.AllPrimaryChildren.Count; i++)
            {
                int ct = ComputeMaxDescendantTierDfs(node.AllPrimaryChildren[i]);
                if (ct > maxT) maxT = ct;
            }
            return maxT;
        }

        private static void PartitionAndOrderSubtreeChildrenDfs(
            InternalNode node,
            Dictionary<string, List<TieredLayoutEdgeInput>> outgoingByNode,
            Dictionary<string, InternalNode> nodeMap,
            TieredSubtreeIncrementalState incrementalState)
        {
            node.SideArtifactChildren.Clear();
            node.BranchChildren.Clear();

            int maxSubtreeTier = ComputeMaxDescendantTierDfs(node);
            for (int i = 0; i < node.AllPrimaryChildren.Count; i++)
            {
                InternalNode ch = node.AllPrimaryChildren[i];
                PartitionAndOrderSubtreeChildrenDfs(ch, outgoingByNode, nodeMap, incrementalState);

                bool isBypassedTerminalArtifact =
                    ch.Source.IsTerminalSideArtifactCandidate &&
                    ch.AllPrimaryChildren.Count == 0 &&
                    !HasAnyDownstreamForwardTarget(ch, outgoingByNode, nodeMap) &&
                    maxSubtreeTier > ch.ActiveTierIndex;

                if (isBypassedTerminalArtifact)
                {
                    node.SideArtifactChildren.Add(ch);
                }
                else
                {
                    node.BranchChildren.Add(ch);
                }
            }

            Comparison<InternalNode> cmp = delegate(InternalNode a, InternalNode b)
            {
                // Keep incremental live-update relative order stable when available
                bool aHasInc = incrementalState != null && incrementalState.StableNodeOrderRank.ContainsKey(a.Id);
                bool bHasInc = incrementalState != null && incrementalState.StableNodeOrderRank.ContainsKey(b.Id);
                if (aHasInc && bHasInc)
                {
                    int ic = incrementalState.StableNodeOrderRank[a.Id].CompareTo(incrementalState.StableNodeOrderRank[b.Id]);
                    if (ic != 0) return ic;
                }

                // Group siblings by logical affinity key so related domains/kinds stay contiguous
                int ac = string.Compare(a.Source.AffinityKey ?? "", b.Source.AffinityKey ?? "", StringComparison.OrdinalIgnoreCase);
                if (ac != 0) return ac;

                int oc = a.Source.OriginalOrder.CompareTo(b.Source.OriginalOrder);
                return oc != 0 ? oc : string.Compare(a.Id, b.Id, StringComparison.OrdinalIgnoreCase);
            };

            if (node.SideArtifactChildren.Count > 1) node.SideArtifactChildren.Sort(cmp);
            if (node.BranchChildren.Count > 1) node.BranchChildren.Sort(cmp);
        }

        private static void SeedPreliminaryVerticalRankDfs(InternalNode node, Dictionary<string, double> ranks, ref int cursor)
        {
            for (int i = 0; i < node.SideArtifactChildren.Count; i++)
            {
                SeedPreliminaryVerticalRankDfs(node.SideArtifactChildren[i], ranks, ref cursor);
            }
            int start = cursor;
            if (node.BranchChildren.Count == 0)
            {
                ranks[node.Id] = cursor++;
                return;
            }
            for (int i = 0; i < node.BranchChildren.Count; i++)
            {
                SeedPreliminaryVerticalRankDfs(node.BranchChildren[i], ranks, ref cursor);
            }
            ranks[node.Id] = (start + cursor - 1) * 0.5;
        }

        private static void CollectSubtreeIdsDfs(InternalNode node, HashSet<string> ids)
        {
            ids.Add(node.Id);
            for (int i = 0; i < node.AllPrimaryChildren.Count; i++)
            {
                CollectSubtreeIdsDfs(node.AllPrimaryChildren[i], ids);
            }
        }

        private static void RefineSiblingOrderBySecondaryMediansDfs(
            InternalNode node,
            Dictionary<string, List<TieredLayoutEdgeInput>> incomingByNode,
            Dictionary<string, List<TieredLayoutEdgeInput>> outgoingByNode,
            Dictionary<string, double> prelimRanks,
            TieredSubtreeIncrementalState incrementalState)
        {
            for (int i = 0; i < node.BranchChildren.Count; i++)
            {
                RefineSiblingOrderBySecondaryMediansDfs(node.BranchChildren[i], incomingByNode, outgoingByNode, prelimRanks, incrementalState);
            }
            if (node.BranchChildren.Count <= 1) return;

            // Only reorder when at least one child has external secondary connections (otherwise preserve affinity/incremental order)
            Dictionary<string, double> baryScore = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
            bool anySecondarySignal = false;

            for (int i = 0; i < node.BranchChildren.Count; i++)
            {
                InternalNode ch = node.BranchChildren[i];
                HashSet<string> subIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                CollectSubtreeIdsDfs(ch, subIds);

                List<double> neighborRanks = new List<double>();
                foreach (string sid in subIds)
                {
                    List<TieredLayoutEdgeInput> inc = incomingByNode[sid];
                    for (int ei = 0; ei < inc.Count; ei++)
                    {
                        string other = inc[ei].FromId;
                        if (string.Equals(other, node.Id, StringComparison.OrdinalIgnoreCase) || subIds.Contains(other)) continue;
                        double r;
                        if (prelimRanks.TryGetValue(other, out r)) neighborRanks.Add(r);
                    }
                    List<TieredLayoutEdgeInput> outs = outgoingByNode[sid];
                    for (int ei = 0; ei < outs.Count; ei++)
                    {
                        string other = outs[ei].ToId;
                        if (string.Equals(other, node.Id, StringComparison.OrdinalIgnoreCase) || subIds.Contains(other)) continue;
                        double r;
                        if (prelimRanks.TryGetValue(other, out r)) neighborRanks.Add(r);
                    }
                }

                if (neighborRanks.Count > 0)
                {
                    anySecondarySignal = true;
                    neighborRanks.Sort();
                    double median = neighborRanks[neighborRanks.Count / 2];
                    double mean = 0.0;
                    for (int k = 0; k < neighborRanks.Count; k++) mean += neighborRanks[k];
                    mean /= neighborRanks.Count;
                    baryScore[ch.Id] = (median * 0.65) + (mean * 0.35);
                }
                else
                {
                    double selfR;
                    baryScore[ch.Id] = prelimRanks.TryGetValue(ch.Id, out selfR) ? selfR : i;
                }
            }

            if (anySecondarySignal)
            {
                node.BranchChildren.Sort(delegate(InternalNode a, InternalNode b)
                {
                    // Preserve incremental live-update stability if already established
                    if (incrementalState != null &&
                        incrementalState.StableNodeOrderRank.ContainsKey(a.Id) &&
                        incrementalState.StableNodeOrderRank.ContainsKey(b.Id))
                    {
                        return incrementalState.StableNodeOrderRank[a.Id].CompareTo(incrementalState.StableNodeOrderRank[b.Id]);
                    }
                    double sa = baryScore[a.Id];
                    double sb = baryScore[b.Id];
                    if (Math.Abs(sa - sb) > 0.25) return sa.CompareTo(sb);
                    int ac = string.Compare(a.Source.AffinityKey ?? "", b.Source.AffinityKey ?? "", StringComparison.OrdinalIgnoreCase);
                    if (ac != 0) return ac;
                    return a.Source.OriginalOrder.CompareTo(b.Source.OriginalOrder);
                });
            }
        }

        private static bool IsCompoundGroupBoundaryBetweenSiblings(InternalNode parent, InternalNode childA, InternalNode childB)
        {
            // Separate distinct multi-node compound subtrees (e.g., Chrome engine subtree vs Edge engine subtree under explorer.exe)
            // by MinUnrelatedGroupGap (100px) so independent relationship branches stay visually distinct!
            if (childA.AllPrimaryChildren.Count > 0 || childB.AllPrimaryChildren.Count > 0)
            {
                return true;
            }
            if (parent.ActiveTierIndex == 0 && (childA.AllPrimaryChildren.Count > 0 || childB.AllPrimaryChildren.Count > 0))
            {
                return true;
            }
            return false;
        }

        private static void ComputeRecursiveSubtreeSpaceBottomUp(
            InternalNode node,
            double siblingGap,
            double groupGap,
            ref int postRank)
        {
            for (int i = 0; i < node.SideArtifactChildren.Count; i++)
            {
                ComputeRecursiveSubtreeSpaceBottomUp(node.SideArtifactChildren[i], siblingGap, groupGap, ref postRank);
            }
            for (int i = 0; i < node.BranchChildren.Count; i++)
            {
                ComputeRecursiveSubtreeSpaceBottomUp(node.BranchChildren[i], siblingGap, groupGap, ref postRank);
            }

            node.GlobalPostOrderRank = postRank++;
            node.UsesPackedLeafSubcolumns = false;
            node.PackedLeafLanes = null;

            double sideBlockH = 0.0;
            if (node.SideArtifactChildren.Count > 0)
            {
                for (int i = 0; i < node.SideArtifactChildren.Count; i++)
                {
                    if (i > 0) sideBlockH += siblingGap;
                    sideBlockH += node.SideArtifactChildren[i].SubtreeHeight;
                }
            }

            double mainChildrenH = 0.0;
            if (node.BranchChildren.Count > 0)
            {
                // Check if ALL BranchChildren of this single parent are pure leaf nodes in the SAME downstream tier
                // and numerous enough (>= 5) to warrant dynamic subcolumns within this parent's dedicated subtree region!
                bool allSameTierPureLeaves = node.BranchChildren.Count >= 5;
                int commonLeafTier = node.BranchChildren[0].ActiveTierIndex;
                int baseLeafSubcol = (commonLeafTier == node.ActiveTierIndex) ? (node.IntraTierSubcol + 1) : 0;

                for (int i = 0; i < node.BranchChildren.Count && allSameTierPureLeaves; i++)
                {
                    InternalNode ch = node.BranchChildren[i];
                    if (ch.AllPrimaryChildren.Count > 0 || ch.ActiveTierIndex != commonLeafTier)
                    {
                        allSameTierPureLeaves = false;
                    }
                }

                if (allSameTierPureLeaves)
                {
                    int cnt = node.BranchChildren.Count;
                    int subCols = cnt >= 19 ? 4 : (cnt >= 11 ? 3 : 2);
                    // Subcolumn-scaled vertical pitch + fractional 1/subCols stagger opens straight >= 20px wire corridors to every subcolumn!
                    double laneVGap = Math.Max(siblingGap + (subCols * 14.0), 44.0 + ((subCols - 1) * 20.0));
                    double affinityBreakExtra = 24.0;

                    List<List<InternalNode>> lanes = PartitionParentLeavesIntoContiguousSubcolumns(
                        node.BranchChildren,
                        subCols,
                        laneVGap,
                        affinityBreakExtra);

                    double maxLaneH = 0.0;
                    double avgH = 0.0;
                    for (int i = 0; i < cnt; i++) avgH += node.BranchChildren[i].Height;
                    avgH /= cnt;
                    double pitchY = avgH + laneVGap;

                    for (int sc = 0; sc < lanes.Count; sc++)
                    {
                        List<InternalNode> lane = lanes[sc];
                        if (lane.Count == 0) continue;
                        double lh = Math.Round((pitchY * sc) / Math.Max(1, lanes.Count));
                        string prevAff = null;
                        for (int k = 0; k < lane.Count; k++)
                        {
                            InternalNode item = lane[k];
                            item.IntraTierSubcol = baseLeafSubcol + sc;
                            if (k > 0)
                            {
                                lh += laneVGap;
                                if (!string.Equals(prevAff, item.Source.AffinityKey, StringComparison.OrdinalIgnoreCase))
                                {
                                    lh += affinityBreakExtra;
                                }
                            }
                            lh += item.Height;
                            prevAff = item.Source.AffinityKey;
                        }
                        if (lh > maxLaneH) maxLaneH = lh;
                    }

                    node.UsesPackedLeafSubcolumns = true;
                    node.PackedLeafLanes = lanes;
                    node.PackedSubcolStartOffset = baseLeafSubcol;
                    node.PackedLaneVGap = laneVGap;
                    node.PackedBlockHeight = maxLaneH;
                    mainChildrenH = maxLaneH;
                }
                else
                {
                    string prevAff = null;
                    for (int i = 0; i < node.BranchChildren.Count; i++)
                    {
                        InternalNode ch = node.BranchChildren[i];
                        if (i > 0)
                        {
                            InternalNode prevCh = node.BranchChildren[i - 1];
                            if (IsCompoundGroupBoundaryBetweenSiblings(node, prevCh, ch))
                            {
                                mainChildrenH += groupGap;
                            }
                            else if (!string.Equals(prevAff, ch.Source.AffinityKey, StringComparison.OrdinalIgnoreCase))
                            {
                                mainChildrenH += Math.Max(siblingGap + 22.0, 62.0);
                            }
                            else
                            {
                                mainChildrenH += siblingGap;
                            }
                        }
                        mainChildrenH += ch.SubtreeHeight;
                        prevAff = ch.Source.AffinityKey;
                    }
                }
            }

            double totalChildrenSpan = 0.0;
            if (sideBlockH > 0.0 && mainChildrenH > 0.0)
            {
                totalChildrenSpan = sideBlockH + Math.Max(siblingGap + 14.0, 54.0) + mainChildrenH;
            }
            else
            {
                totalChildrenSpan = sideBlockH + mainChildrenH;
            }

            node.SubtreeHeight = Math.Max(node.Height, totalChildrenSpan);
        }

        private static List<List<InternalNode>> PartitionParentLeavesIntoContiguousSubcolumns(
            List<InternalNode> siblings,
            int subCols,
            double laneVGap,
            double affinityBreakExtra)
        {
            List<List<InternalNode>> lanes = new List<List<InternalNode>>(subCols);
            for (int sc = 0; sc < subCols; sc++) lanes.Add(new List<InternalNode>());

            // Group contiguous affinity runs so related domains/subnets stay together in the same subcolumn
            List<List<InternalNode>> clusters = new List<List<InternalNode>>();
            Dictionary<string, List<InternalNode>> byAff = new Dictionary<string, List<InternalNode>>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < siblings.Count; i++)
            {
                string key = siblings[i].Source.AffinityKey ?? "";
                List<InternalNode> cl;
                if (!byAff.TryGetValue(key, out cl))
                {
                    cl = new List<InternalNode>();
                    byAff[key] = cl;
                    clusters.Add(cl);
                }
                cl.Add(siblings[i]);
            }

            double[] laneHeights = new double[subCols];
            int chunkCap = Math.Max(3, (siblings.Count + subCols - 1) / subCols);

            for (int ci = 0; ci < clusters.Count; ci++)
            {
                List<InternalNode> cl = clusters[ci];
                int idx = 0;
                while (idx < cl.Count)
                {
                    int bestLane = 0;
                    for (int sc = 1; sc < subCols; sc++)
                    {
                        if (laneHeights[sc] < laneHeights[bestLane]) bestLane = sc;
                    }
                    int take = Math.Min(chunkCap, cl.Count - idx);
                    if (lanes[bestLane].Count > 0) laneHeights[bestLane] += affinityBreakExtra;
                    for (int t = 0; t < take; t++)
                    {
                        InternalNode item = cl[idx + t];
                        if (lanes[bestLane].Count > 0) laneHeights[bestLane] += laneVGap;
                        laneHeights[bestLane] += item.Height;
                        lanes[bestLane].Add(item);
                    }
                    idx += take;
                }
            }
            return lanes;
        }

        private static void PositionSubtreeTopDown(
            InternalNode node,
            double subtreeTopY,
            double[][] subcolStartX,
            double[][] subcolMaxWidths,
            int tierCount,
            double siblingGap,
            double groupGap)
        {
            node.AllocatedTopY = subtreeTopY;
            double colStart = subcolStartX[node.ActiveTierIndex][node.IntraTierSubcol];
            double colMaxW = subcolMaxWidths[node.ActiveTierIndex][node.IntraTierSubcol];
            node.FinalX = Math.Round(colStart + ((colMaxW - node.Width) * 0.5));

            if (node.SideArtifactChildren.Count == 0 && node.BranchChildren.Count == 0)
            {
                node.FinalY = Math.Round(subtreeTopY + ((node.SubtreeHeight - node.Height) * 0.5));
                return;
            }

            double curY = subtreeTopY;

            // 1. Place optional upper terminal side-artifacts (e.g., Registry / Child binary above horizontal network wire corridor)
            for (int i = 0; i < node.SideArtifactChildren.Count; i++)
            {
                InternalNode side = node.SideArtifactChildren[i];
                PositionSubtreeTopDown(side, curY, subcolStartX, subcolMaxWidths, tierCount, siblingGap, groupGap);
                curY += side.SubtreeHeight + siblingGap;
            }

            if (node.SideArtifactChildren.Count > 0 && node.BranchChildren.Count > 0)
            {
                curY += 14.0; // Extra corridor clearance between upper side-branch and main horizontal flow
            }

            // 2. Place main branch children / packed leaf subcolumns
            double firstMainChildCenterY = double.NaN;
            double lastMainChildCenterY = double.NaN;

            if (node.UsesPackedLeafSubcolumns && node.PackedLeafLanes != null)
            {
                double avgH = 0.0;
                for (int i = 0; i < node.BranchChildren.Count; i++) avgH += node.BranchChildren[i].Height;
                avgH /= Math.Max(1, node.BranchChildren.Count);
                double pitchY = avgH + node.PackedLaneVGap;
                double affinityBreakExtra = 24.0;

                double minLeafCenterY = double.MaxValue;
                double maxLeafCenterY = double.MinValue;

                for (int sc = 0; sc < node.PackedLeafLanes.Count; sc++)
                {
                    List<InternalNode> lane = node.PackedLeafLanes[sc];
                    if (lane.Count == 0) continue;
                    double laneStaggerY = Math.Round((pitchY * sc) / Math.Max(1, node.PackedLeafLanes.Count));
                    double laneY = curY + laneStaggerY;
                    string prevAff = null;
                    for (int k = 0; k < lane.Count; k++)
                    {
                        InternalNode leaf = lane[k];
                        if (k > 0 && !string.Equals(prevAff, leaf.Source.AffinityKey, StringComparison.OrdinalIgnoreCase))
                        {
                            laneY += affinityBreakExtra;
                        }
                        double leafColX = subcolStartX[leaf.ActiveTierIndex][leaf.IntraTierSubcol];
                        double leafMaxW = subcolMaxWidths[leaf.ActiveTierIndex][leaf.IntraTierSubcol];
                        leaf.FinalX = Math.Round(leafColX + ((leafMaxW - leaf.Width) * 0.5));
                        leaf.FinalY = Math.Round(laneY);

                        if (leaf.CenterY < minLeafCenterY) minLeafCenterY = leaf.CenterY;
                        if (leaf.CenterY > maxLeafCenterY) maxLeafCenterY = leaf.CenterY;

                        laneY += leaf.Height + node.PackedLaneVGap;
                        prevAff = leaf.Source.AffinityKey;
                    }
                }

                if (minLeafCenterY <= maxLeafCenterY)
                {
                    firstMainChildCenterY = minLeafCenterY;
                    lastMainChildCenterY = maxLeafCenterY;
                }
            }
            else if (node.BranchChildren.Count > 0)
            {
                // Calculate total main branch block height so if parent box itself is taller than children block, children center beside parent!
                double mainBlockH = 0.0;
                string prevAff = null;
                for (int i = 0; i < node.BranchChildren.Count; i++)
                {
                    InternalNode ch = node.BranchChildren[i];
                    if (i > 0)
                    {
                        InternalNode prevCh = node.BranchChildren[i - 1];
                        if (IsCompoundGroupBoundaryBetweenSiblings(node, prevCh, ch))
                            mainBlockH += groupGap;
                        else if (!string.Equals(prevAff, ch.Source.AffinityKey, StringComparison.OrdinalIgnoreCase))
                            mainBlockH += Math.Max(siblingGap + 22.0, 62.0);
                        else
                            mainBlockH += siblingGap;
                    }
                    mainBlockH += ch.SubtreeHeight;
                    prevAff = ch.Source.AffinityKey;
                }

                if (node.SideArtifactChildren.Count == 0 && node.SubtreeHeight > mainBlockH + 1.0)
                {
                    curY = subtreeTopY + ((node.SubtreeHeight - mainBlockH) * 0.5);
                }

                // Controlled progressive horizontal stagger (22px step) for 2..4 single-column leaf destinations in the final tier
                bool isProgressiveFinalLeafCascade = node.BranchChildren.Count >= 2 && node.BranchChildren.Count <= 4;
                for (int i = 0; i < node.BranchChildren.Count && isProgressiveFinalLeafCascade; i++)
                {
                    InternalNode ch = node.BranchChildren[i];
                    if (ch.AllPrimaryChildren.Count > 0 || ch.ActiveTierIndex != tierCount - 1)
                    {
                        isProgressiveFinalLeafCascade = false;
                    }
                }

                prevAff = null;
                for (int i = 0; i < node.BranchChildren.Count; i++)
                {
                    InternalNode ch = node.BranchChildren[i];
                    if (i > 0)
                    {
                        InternalNode prevCh = node.BranchChildren[i - 1];
                        if (IsCompoundGroupBoundaryBetweenSiblings(node, prevCh, ch))
                            curY += groupGap;
                        else if (!string.Equals(prevAff, ch.Source.AffinityKey, StringComparison.OrdinalIgnoreCase))
                            curY += Math.Max(siblingGap + 22.0, 62.0);
                        else
                            curY += siblingGap;
                    }
                    PositionSubtreeTopDown(ch, curY, subcolStartX, subcolMaxWidths, tierCount, siblingGap, groupGap);
                    if (isProgressiveFinalLeafCascade)
                    {
                        double colBaseX = subcolStartX[ch.ActiveTierIndex][ch.IntraTierSubcol];
                        ch.FinalX = Math.Round(colBaseX + (i * 22.0));
                    }
                    if (i == 0) firstMainChildCenterY = ch.CenterY;
                    lastMainChildCenterY = ch.CenterY;
                    curY += ch.SubtreeHeight;
                    prevAff = ch.Source.AffinityKey;
                }
            }

            // 3. Parent-Centric Vertical Alignment:
            //    - Single main child (and no upper side-artifact): exact horizontal center alignment!
            //    - Multiple main children: vertical center of main children fan-out!
            //    - Only side-artifact children: vertical center of side-artifacts!
            double targetCenterY;
            if (!double.IsNaN(firstMainChildCenterY) && !double.IsNaN(lastMainChildCenterY))
            {
                targetCenterY = (firstMainChildCenterY + lastMainChildCenterY) * 0.5;
            }
            else if (node.SideArtifactChildren.Count > 0)
            {
                double firstSideC = node.SideArtifactChildren[0].CenterY;
                double lastSideC = node.SideArtifactChildren[node.SideArtifactChildren.Count - 1].CenterY;
                targetCenterY = (firstSideC + lastSideC) * 0.5;
            }
            else
            {
                targetCenterY = subtreeTopY + (node.SubtreeHeight * 0.5);
            }

            double minAllowedTop = subtreeTopY;
            double maxAllowedTop = Math.Max(subtreeTopY, subtreeTopY + node.SubtreeHeight - node.Height);
            double computedTop = Math.Round(WidgetTheme.ClampSafe(targetCenterY - (node.Height * 0.5), minAllowedTop, maxAllowedTop));

            // Smooth S-curve root lineage step when single child has an upper side-branch (e.g., cmd.exe -> ssh.exe + Registry)
            if (node.PrimaryParent == null && node.SideArtifactChildren.Count == 0 && node.BranchChildren.Count == 1 &&
                node.BranchChildren[0].SideArtifactChildren.Count > 0)
            {
                double minStepTop = node.BranchChildren[0].FinalY + 18.0;
                if (computedTop < minStepTop)
                {
                    computedTop = Math.Round(WidgetTheme.ClampSafe(minStepTop, minAllowedTop, maxAllowedTop));
                }
            }
            node.FinalY = computedTop;
        }

        private static void ResolveIntraSubcolumnVerticalClearance(
            List<InternalNode> allNodes,
            int tierCount,
            int[] tierSubcolCount,
            double minGapY,
            double minTopY)
        {
            for (int t = 0; t < tierCount; t++)
            {
                for (int s = 0; s < tierSubcolCount[t]; s++)
                {
                    List<InternalNode> lane = new List<InternalNode>();
                    for (int i = 0; i < allNodes.Count; i++)
                    {
                        InternalNode n = allNodes[i];
                        if (n.ActiveTierIndex == t && n.IntraTierSubcol == s) lane.Add(n);
                    }
                    if (lane.Count <= 1) continue;

                    lane.Sort(delegate(InternalNode a, InternalNode b)
                    {
                        int yc = a.FinalY.CompareTo(b.FinalY);
                        return yc != 0 ? yc : a.GlobalPostOrderRank.CompareTo(b.GlobalPostOrderRank);
                    });

                    if (lane[0].FinalY < minTopY) lane[0].FinalY = minTopY;
                    for (int i = 1; i < lane.Count; i++)
                    {
                        double reqTop = lane[i - 1].FinalY + lane[i - 1].Height + minGapY;
                        if (lane[i].FinalY < reqTop)
                        {
                            lane[i].FinalY = Math.Round(reqTop);
                        }
                    }
                }
            }
        }

        // =========================================================================
        // 8. DESTINATION-ORDERED BOUNDARY ANCHORS, OBSTACLE-AVOIDING BÉZIER ROUTER
        //    (>= 20px CLEARANCE), LABEL COLLISION SOLVER & GEOMETRY VALIDATOR
        // =========================================================================

        public static double EstimateEdgeLabelPillWidth(string labelText)
        {
            if (string.IsNullOrEmpty(labelText)) return 0.0;
            return Math.Max(58.0, (labelText.Length * 6.45) + 18.0);
        }

        public static List<TieredRoutedEdgeOutput> RouteAllTieredEdges(
            IList<TieredLayoutEdgeInput> edges,
            IDictionary<string, Rect> nodeRects,
            IList<Tuple<double, double, double, string>> tierBanners,
            HashSet<int> secondaryEdgeIndices,
            double desiredClearancePx)
        {
            List<TieredRoutedEdgeOutput> results = new List<TieredRoutedEdgeOutput>();
            if (edges == null || edges.Count == 0 || nodeRects == null || nodeRects.Count == 0) return results;

            // Collect valid visible edges
            List<TieredLayoutEdgeInput> activeEdges = new List<TieredLayoutEdgeInput>(edges.Count);
            for (int i = 0; i < edges.Count; i++)
            {
                TieredLayoutEdgeInput e = edges[i];
                if (e == null || string.IsNullOrEmpty(e.FromId) || string.IsNullOrEmpty(e.ToId)) continue;
                if (!nodeRects.ContainsKey(e.FromId) || !nodeRects.ContainsKey(e.ToId)) continue;
                activeEdges.Add(e);
            }
            if (activeEdges.Count == 0) return results;

            // Distribute outgoing ports along source boundary sorted by destination Y,
            // AND incoming ports along destination boundary sorted by source Y!
            Dictionary<string, List<TieredLayoutEdgeInput>> outBySource = new Dictionary<string, List<TieredLayoutEdgeInput>>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, List<TieredLayoutEdgeInput>> inByTarget = new Dictionary<string, List<TieredLayoutEdgeInput>>(StringComparer.OrdinalIgnoreCase);

            for (int i = 0; i < activeEdges.Count; i++)
            {
                TieredLayoutEdgeInput e = activeEdges[i];
                List<TieredLayoutEdgeInput> oList;
                if (!outBySource.TryGetValue(e.FromId, out oList))
                {
                    oList = new List<TieredLayoutEdgeInput>();
                    outBySource[e.FromId] = oList;
                }
                oList.Add(e);

                List<TieredLayoutEdgeInput> iList;
                if (!inByTarget.TryGetValue(e.ToId, out iList))
                {
                    iList = new List<TieredLayoutEdgeInput>();
                    inByTarget[e.ToId] = iList;
                }
                iList.Add(e);
            }

            Dictionary<int, double> outPortYByEdgeIdx = new Dictionary<int, double>();
            foreach (KeyValuePair<string, List<TieredLayoutEdgeInput>> kv in outBySource)
            {
                Rect srcR = nodeRects[kv.Key];
                List<TieredLayoutEdgeInput> list = kv.Value;
                list.Sort(delegate(TieredLayoutEdgeInput a, TieredLayoutEdgeInput b)
                {
                    Rect ta = nodeRects[a.ToId];
                    Rect tb = nodeRects[b.ToId];
                    double ya = ta.Top + (ta.Height * 0.5);
                    double yb = tb.Top + (tb.Height * 0.5);
                    int yc = ya.CompareTo(yb);
                    if (yc != 0) return yc;
                    int xc = ta.Left.CompareTo(tb.Left);
                    return xc != 0 ? xc : a.EdgeIndex.CompareTo(b.EdgeIndex);
                });
                AssignDistributedPortY(srcR, list, outPortYByEdgeIdx);
            }

            Dictionary<int, double> inPortYByEdgeIdx = new Dictionary<int, double>();
            foreach (KeyValuePair<string, List<TieredLayoutEdgeInput>> kv in inByTarget)
            {
                Rect dstR = nodeRects[kv.Key];
                List<TieredLayoutEdgeInput> list = kv.Value;
                list.Sort(delegate(TieredLayoutEdgeInput a, TieredLayoutEdgeInput b)
                {
                    Rect sa = nodeRects[a.FromId];
                    Rect sb = nodeRects[b.FromId];
                    double ya = sa.Top + (sa.Height * 0.5);
                    double yb = sb.Top + (sb.Height * 0.5);
                    int yc = ya.CompareTo(yb);
                    if (yc != 0) return yc;
                    int xc = sa.Left.CompareTo(sb.Left);
                    return xc != 0 ? xc : a.EdgeIndex.CompareTo(b.EdgeIndex);
                });
                AssignDistributedPortY(dstR, list, inPortYByEdgeIdx);
            }

            // Route primary edges first so primary subtree relationships establish clean direct lanes, then secondary edges
            activeEdges.Sort(delegate(TieredLayoutEdgeInput a, TieredLayoutEdgeInput b)
            {
                bool aSec = secondaryEdgeIndices != null && secondaryEdgeIndices.Contains(a.EdgeIndex);
                bool bSec = secondaryEdgeIndices != null && secondaryEdgeIndices.Contains(b.EdgeIndex);
                if (aSec != bSec) return aSec ? 1 : -1;
                return a.EdgeIndex.CompareTo(b.EdgeIndex);
            });

            List<Rect> bannerRects = new List<Rect>();
            if (tierBanners != null)
            {
                for (int i = 0; i < tierBanners.Count; i++)
                {
                    Tuple<double, double, double, string> tb = tierBanners[i];
                    if (tb != null && tb.Item3 > 10.0)
                    {
                        bannerRects.Add(new Rect(tb.Item1, tb.Item2, tb.Item3, 30.0));
                    }
                }
            }

            List<Rect> allNodeAndBannerRects = new List<Rect>(nodeRects.Count + bannerRects.Count);
            foreach (KeyValuePair<string, Rect> kv in nodeRects) allNodeAndBannerRects.Add(kv.Value);
            for (int i = 0; i < bannerRects.Count; i++) allNodeAndBannerRects.Add(bannerRects[i]);

            List<Rect> placedLabels = new List<Rect>();
            List<Point[]> routedPolylines = new List<Point[]>();

            for (int i = 0; i < activeEdges.Count; i++)
            {
                TieredLayoutEdgeInput e = activeEdges[i];
                Rect fromR = nodeRects[e.FromId];
                Rect toR = nodeRects[e.ToId];
                bool isSec = secondaryEdgeIndices != null && secondaryEdgeIndices.Contains(e.EdgeIndex);

                List<Rect> unrelatedNodes = new List<Rect>(nodeRects.Count + bannerRects.Count);
                foreach (KeyValuePair<string, Rect> kv in nodeRects)
                {
                    if (string.Equals(kv.Key, e.FromId, StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(kv.Key, e.ToId, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }
                    unrelatedNodes.Add(kv.Value);
                }
                for (int bi = 0; bi < bannerRects.Count; bi++) unrelatedNodes.Add(bannerRects[bi]);

                double startY = outPortYByEdgeIdx.ContainsKey(e.EdgeIndex)
                    ? outPortYByEdgeIdx[e.EdgeIndex]
                    : (fromR.Top + (fromR.Height * 0.5));
                double endY = inPortYByEdgeIdx.ContainsKey(e.EdgeIndex)
                    ? inPortYByEdgeIdx[e.EdgeIndex]
                    : (toR.Top + (toR.Height * 0.5));

                Point tipPt;
                Vector tipDir;
                Point[] sampled;
                PathGeometry geom = BuildCleanHorizontalBezierWithClearance(
                    fromR,
                    toR,
                    startY,
                    endY,
                    unrelatedNodes,
                    routedPolylines,
                    Math.Max(6.5, desiredClearancePx),
                    out tipPt,
                    out tipDir,
                    out sampled);

                Rect labelBox;
                Point labelCenter = ResolveZeroCollisionLabelPlacement(
                    sampled,
                    e.Label,
                    allNodeAndBannerRects,
                    placedLabels,
                    routedPolylines,
                    out labelBox);

                if (!labelBox.IsEmpty)
                {
                    placedLabels.Add(labelBox);
                }
                routedPolylines.Add(sampled);

                results.Add(new TieredRoutedEdgeOutput
                {
                    EdgeIndex = e.EdgeIndex,
                    Geometry = geom,
                    ArrowTip = tipPt,
                    ArrowDirection = tipDir,
                    LabelCenter = labelCenter,
                    LabelBox = labelBox,
                    SampledPoints = sampled,
                    IsSecondaryRelationship = isSec
                });
            }

            return results;
        }

        private static void AssignDistributedPortY(Rect card, List<TieredLayoutEdgeInput> sortedEdges, Dictionary<int, double> targetMap)
        {
            int count = sortedEdges.Count;
            if (count == 1)
            {
                targetMap[sortedEdges[0].EdgeIndex] = card.Top + (card.Height * 0.5);
                return;
            }
            double pad = Math.Min(card.Height * 0.30, Math.Max(14.0, card.Height * 0.18));
            double minY = card.Top + pad;
            double maxY = Math.Max(minY, card.Bottom - pad);
            for (int i = 0; i < count; i++)
            {
                double t = i / (double)(count - 1);
                targetMap[sortedEdges[i].EdgeIndex] = Math.Round(minY + ((maxY - minY) * t), 1);
            }
        }

        private static PathGeometry BuildCleanHorizontalBezierWithClearance(
            Rect fromR,
            Rect toR,
            double startPortY,
            double endPortY,
            List<Rect> unrelatedObstacles,
            List<Point[]> priorPolylines,
            double targetClearancePx,
            out Point endAnchorPt,
            out Vector endTipDir,
            out Point[] outSamples)
        {
            Point fromC = new Point(fromR.Left + (fromR.Width * 0.5), fromR.Top + (fromR.Height * 0.5));
            Point toC = new Point(toR.Left + (toR.Width * 0.5), toR.Top + (toR.Height * 0.5));

            bool horizontal = Math.Abs(toC.X - fromC.X) > (Math.Min(fromR.Width, toR.Width) * 0.35);
            Point startPt;
            Point endPt;
            Point c1;
            Point c2;

            if (horizontal)
            {
                bool goRight = toC.X >= fromC.X;
                startPt = new Point(goRight ? fromR.Right : fromR.Left, startPortY);
                endPt = new Point(goRight ? toR.Left : toR.Right, endPortY);
                double dx = Math.Abs(endPt.X - startPt.X);
                double ctrl = Math.Max(40.0, Math.Min(220.0, dx * 0.42));
                c1 = new Point(startPt.X + (goRight ? ctrl : -ctrl), startPt.Y);
                c2 = new Point(endPt.X + (goRight ? -ctrl : ctrl), endPt.Y);
            }
            else
            {
                bool goDown = toC.Y >= fromC.Y;
                startPt = new Point(fromC.X, goDown ? fromR.Bottom : fromR.Top);
                endPt = new Point(toC.X, goDown ? toR.Top : toR.Bottom);
                double dy = Math.Abs(endPt.Y - startPt.Y);
                double ctrl = Math.Max(34.0, Math.Min(180.0, dy * 0.44));
                c1 = new Point(startPt.X, startPt.Y + (goDown ? ctrl : -ctrl));
                c2 = new Point(endPt.X, endPt.Y + (goDown ? -ctrl : ctrl));
            }

            Rect selfFromInner = new Rect(fromR.Left + 2.0, fromR.Top + 2.0, Math.Max(2.0, fromR.Width - 4.0), Math.Max(2.0, fromR.Height - 4.0));
            Rect selfToInner = new Rect(toR.Left + 2.0, toR.Top + 2.0, Math.Max(2.0, toR.Width - 4.0), Math.Max(2.0, toR.Height - 4.0));

            // Cascade clearance from requested 20px down to 10px -> 4px only when manually dragged cards sit tightly packed,
            // ALWAYS strictly enforcing 0 intersections with actual card bounds!
            double[] clearancePasses = new double[] { targetClearancePx, 12.0, 6.0, 1.5 };
            for (int pass = 0; pass < clearancePasses.Length; pass++)
            {
                double pad = clearancePasses[pass];
                List<Rect> inflated = BuildInflatedObstacles(unrelatedObstacles, pad, startPt, endPt);

                Point[] directPts = SampleCubic(startPt, c1, c2, endPt, 56);
                if (CountObstacleHits(directPts, inflated, selfFromInner, selfToInner) == 0)
                {
                    endAnchorPt = endPt;
                    endTipDir = (endPt - c2).Length > 0.5 ? (endPt - c2) : (endPt - startPt);
                    outSamples = directPts;
                    return MakeSingleCubicGeometry(startPt, c1, c2, endPt);
                }

                // Try smooth single-cubic bow deflections first
                Vector chord = endPt - startPt;
                double chordLen = Math.Max(24.0, chord.Length);
                Vector unitChord = chord / chordLen;
                Vector unitNormal = new Vector(-unitChord.Y, unitChord.X);
                Point midChord = new Point((startPt.X + endPt.X) * 0.5, (startPt.Y + endPt.Y) * 0.5);

                double preferredSign;
                Rect hitHull = ComputeHitObstacleHull(directPts, inflated, startPt, endPt, out preferredSign, midChord, unitNormal);
                double[] bowSteps = new double[] { 18.0, 32.0, 50.0, 72.0, 98.0, 130.0, 168.0, 215.0 };
                double[] signs = new double[] { preferredSign, -preferredSign };

                for (int b = 0; b < bowSteps.Length; b++)
                {
                    for (int s = 0; s < signs.Length; s++)
                    {
                        Vector bow = unitNormal * (bowSteps[b] * signs[s]);
                        Point bc1 = c1 + bow;
                        Point bc2 = c2 + bow;
                        Point[] bPts = SampleCubic(startPt, bc1, bc2, endPt, 56);
                        if (CountObstacleHits(bPts, inflated, selfFromInner, selfToInner) == 0)
                        {
                            endAnchorPt = endPt;
                            endTipDir = (endPt - bc2).Length > 0.5 ? (endPt - bc2) : (endPt - startPt);
                            outSamples = bPts;
                            return MakeSingleCubicGeometry(startPt, bc1, bc2, endPt);
                        }
                    }
                }

                // Try C1 smooth two-segment & three-segment corridor detours above/below blocking cards (INCLUDING horizontal gap channels between stacked cards!)
                List<Point> candidateWaypoints = BuildCorridorWaypoints(startPt, endPt, midChord, hitHull, inflated, unitNormal, preferredSign);
                PathGeometry bestTwoSeg = null;
                Point[] bestTwoPts = null;
                Vector bestTwoTip = endPt - startPt;
                double bestTwoCost = double.MaxValue;

                for (int w = 0; w < candidateWaypoints.Count; w++)
                {
                    Point wp = candidateWaypoints[w];
                    Point s1c1, s1c2, s2c1, s2c2;
                    BuildSmoothWaypointControls(startPt, wp, endPt, horizontal, out s1c1, out s1c2, out s2c1, out s2c2);
                    Point[] pts = SampleTwoCubics(startPt, s1c1, s1c2, wp, s2c1, s2c2, endPt, 32);
                    if (CountObstacleHits(pts, inflated, selfFromInner, selfToInner) == 0)
                    {
                        int crossings = CountPolylineCrossings(pts, priorPolylines);
                        double cost = ComputeLength(pts) + (crossings * 180.0);
                        if (cost < bestTwoCost)
                        {
                            bestTwoCost = cost;
                            bestTwoPts = pts;
                            bestTwoTip = (endPt - s2c2).Length > 0.5 ? (endPt - s2c2) : (endPt - wp);
                            bestTwoSeg = MakeTwoCubicGeometry(startPt, s1c1, s1c2, wp, s2c1, s2c2, endPt);
                        }
                    }
                }

                if (bestTwoSeg != null)
                {
                    endAnchorPt = endPt;
                    endTipDir = bestTwoTip;
                    outSamples = bestTwoPts;
                    return bestTwoSeg;
                }

                // 3-segment exact horizontal channel solver across ALL intermediate subcolumn obstacles:
                // Transitions Y strictly before minObstacleX and after maxObstacleX while gliding horizontally through open Y-channels!
                double spanMinX = Math.Min(startPt.X, endPt.X);
                double spanMaxX = Math.Max(startPt.X, endPt.X);
                double goSign = endPt.X >= startPt.X ? 1.0 : -1.0;

                List<Rect> spanObstacles = new List<Rect>();
                double minObsLeft = double.MaxValue;
                double maxObsRight = double.MinValue;
                double minObsTop = double.MaxValue;
                double maxObsBot = double.MinValue;

                for (int i = 0; i < inflated.Count; i++)
                {
                    Rect r = inflated[i];
                    double rCx = r.Left + (r.Width * 0.5);
                    if (rCx > spanMinX + 55.0 && rCx < spanMaxX - 55.0)
                    {
                        spanObstacles.Add(r);
                        if (r.Left < minObsLeft) minObsLeft = r.Left;
                        if (r.Right > maxObsRight) maxObsRight = r.Right;
                        if (r.Top < minObsTop) minObsTop = r.Top;
                        if (r.Bottom > maxObsBot) maxObsBot = r.Bottom;
                    }
                }

                if (spanObstacles.Count > 0 && minObsLeft < maxObsRight)
                {
                    double leftChannelX = WidgetTheme.ClampSafe(minObsLeft - 10.0, spanMinX + 14.0, spanMaxX - 28.0);
                    double rightChannelX = WidgetTheme.ClampSafe(maxObsRight + 10.0, leftChannelX + 14.0, spanMaxX - 12.0);
                    if (leftChannelX < rightChannelX)
                    {
                        double w1X = goSign > 0 ? leftChannelX : rightChannelX;
                        double w2X = goSign > 0 ? rightChannelX : leftChannelX;

                        // Merge blocked Y-intervals across [leftChannelX .. rightChannelX] to discover every open internal horizontal channel!
                        List<Point> yIntervals = new List<Point>(spanObstacles.Count);
                        for (int i = 0; i < spanObstacles.Count; i++)
                        {
                            Rect r = spanObstacles[i];
                            if (r.Right >= leftChannelX && r.Left <= rightChannelX)
                            {
                                yIntervals.Add(new Point(r.Top, r.Bottom));
                            }
                        }
                        yIntervals.Sort(delegate(Point a, Point b) { return a.X.CompareTo(b.X); });

                        List<Point> mergedY = new List<Point>();
                        for (int i = 0; i < yIntervals.Count; i++)
                        {
                            if (mergedY.Count == 0 || yIntervals[i].X > mergedY[mergedY.Count - 1].Y)
                            {
                                mergedY.Add(yIntervals[i]);
                            }
                            else
                            {
                                Point last = mergedY[mergedY.Count - 1];
                                mergedY[mergedY.Count - 1] = new Point(last.X, Math.Max(last.Y, yIntervals[i].Y));
                            }
                        }

                        List<double> candidateCorrY = new List<double>();
                        for (int i = 0; i + 1 < mergedY.Count; i++)
                        {
                            double openGap = mergedY[i + 1].X - mergedY[i].Y;
                            if (openGap >= 2.0)
                            {
                                candidateCorrY.Add((mergedY[i].Y + mergedY[i + 1].X) * 0.5);
                            }
                        }
                        double[] outerOffs = new double[] { 12.0, 30.0, 56.0, 92.0, 140.0, 205.0, 285.0 };
                        for (int oi = 0; oi < outerOffs.Length; oi++)
                        {
                            candidateCorrY.Add(minObsTop - outerOffs[oi]);
                            candidateCorrY.Add(maxObsBot + outerOffs[oi]);
                        }

                        double midTargetY = (startPt.Y + endPt.Y) * 0.5;
                        candidateCorrY.Sort(delegate(double a, double b)
                        {
                            return Math.Abs(a - midTargetY).CompareTo(Math.Abs(b - midTargetY));
                        });

                        PathGeometry best3 = null;
                        Point[] best3Pts = null;
                        Vector best3Tip = endPt - startPt;
                        double best3Cost = double.MaxValue;

                        for (int cyIdx = 0; cyIdx < candidateCorrY.Count; cyIdx++)
                        {
                            double cy = candidateCorrY[cyIdx];
                            if (cy < 42.0) continue; // Keep clear of top Tier banners at Y=8..38

                            Point w1 = new Point(w1X, cy);
                            Point w2 = new Point(w2X, cy);
                            double dx1 = Math.Max(12.0, Math.Abs(w1.X - startPt.X) * 0.52);
                            double dx2 = Math.Max(14.0, Math.Abs(w2.X - w1.X) * 0.34);
                            double dx3 = Math.Max(12.0, Math.Abs(endPt.X - w2.X) * 0.52);

                            Point ac1 = new Point(startPt.X + (goSign * dx1), startPt.Y);
                            Point ac2 = new Point(w1.X - (goSign * dx1), cy);
                            Point bc1 = new Point(w1.X + (goSign * dx2), cy);
                            Point bc2 = new Point(w2.X - (goSign * dx2), cy);
                            Point cc1 = new Point(w2.X + (goSign * dx3), cy);
                            Point cc2 = new Point(endPt.X - (goSign * dx3), endPt.Y);

                            Point[] p1 = SampleCubic(startPt, ac1, ac2, w1, 20);
                            Point[] p2 = SampleCubic(w1, bc1, bc2, w2, 20);
                            Point[] p3 = SampleCubic(w2, cc1, cc2, endPt, 20);
                            Point[] merged = MergeThree(p1, p2, p3);

                            if (CountObstacleHits(merged, inflated, selfFromInner, selfToInner) == 0)
                            {
                                int crossings = CountPolylineCrossings(merged, priorPolylines);
                                double cost = ComputeLength(merged) + (crossings * 180.0);
                                if (cost < best3Cost)
                                {
                                    best3Cost = cost;
                                    best3Pts = merged;
                                    best3Tip = (endPt - cc2).Length > 0.5 ? (endPt - cc2) : (endPt - w2);
                                    PathFigure fig = new PathFigure { StartPoint = startPt, IsClosed = false };
                                    fig.Segments.Add(new BezierSegment(ac1, ac2, w1, true));
                                    fig.Segments.Add(new BezierSegment(bc1, bc2, w2, true));
                                    fig.Segments.Add(new BezierSegment(cc1, cc2, endPt, true));
                                    PathGeometry g3 = new PathGeometry();
                                    g3.Figures.Add(fig);
                                    best3 = g3;
                                    if (crossings == 0) break;
                                }
                            }
                        }

                        if (best3 != null)
                        {
                            endAnchorPt = endPt;
                            endTipDir = best3Tip;
                            outSamples = best3Pts;
                            return best3;
                        }
                    }
                }
            }

            // Fallback to general WidgetTheme obstacle-avoiding router
            List<Rect> dummyLabels = new List<Rect>();
            Point dummyLbl;
            PathGeometry fb = WidgetTheme.BuildObstacleAvoidingEdgeGeometry(
                fromR, toR, unrelatedObstacles, dummyLabels, horizontal, 0, "", out endAnchorPt, out endTipDir, out dummyLbl);
            outSamples = SampleCubic(startPt, c1, c2, endPt, 48);
            return fb;
        }

        private static List<Point> BuildCorridorWaypoints(
            Point startPt,
            Point endPt,
            Point midChord,
            Rect hitHull,
            List<Rect> inflatedObs,
            Vector unitNormal,
            double preferredSign)
        {
            List<Point> wps = new List<Point>();

            // 1) Horizontal inter-card gap channels between stacked cards in intermediate subcolumns!
            List<Rect> blockingSortedY = new List<Rect>();
            double minX = Math.Min(startPt.X, endPt.X);
            double maxX = Math.Max(startPt.X, endPt.X);
            for (int i = 0; i < inflatedObs.Count; i++)
            {
                Rect r = inflatedObs[i];
                if (r.Right >= minX && r.Left <= maxX)
                {
                    blockingSortedY.Add(r);
                }
            }
            blockingSortedY.Sort(delegate(Rect a, Rect b) { return a.Top.CompareTo(b.Top); });
            for (int i = 0; i + 1 < blockingSortedY.Count; i++)
            {
                double gapTop = blockingSortedY[i].Bottom;
                double gapBot = blockingSortedY[i + 1].Top;
                if (gapBot - gapTop >= 4.0)
                {
                    double gapMidY = (gapTop + gapBot) * 0.5;
                    double gapMidX = (blockingSortedY[i].Left + blockingSortedY[i].Right) * 0.5;
                    wps.Add(new Point(gapMidX, gapMidY));
                }
            }

            // 2) Above / below hull & normal deflections
            double[] margins = new double[] { 12.0, 26.0, 46.0, 74.0, 112.0, 164.0, 230.0 };
            for (int i = 0; i < margins.Length; i++)
            {
                double m = margins[i];
                wps.Add(new Point(midChord.X, hitHull.Top - m));
                wps.Add(new Point(midChord.X, hitHull.Bottom + m));
                wps.Add(midChord + (unitNormal * ((m + 20.0) * preferredSign)));
                wps.Add(midChord - (unitNormal * ((m + 20.0) * preferredSign)));
                wps.Add(new Point(hitHull.Left - m, hitHull.Top - m));
                wps.Add(new Point(hitHull.Right + m, hitHull.Top - m));
                wps.Add(new Point(hitHull.Left - m, hitHull.Bottom + m));
                wps.Add(new Point(hitHull.Right + m, hitHull.Bottom + m));
            }
            return wps;
        }

        private static Point ResolveZeroCollisionLabelPlacement(
            Point[] samples,
            string labelText,
            List<Rect> allNodesAndBanners,
            List<Rect> placedLabels,
            List<Point[]> priorPolylines,
            out Rect chosenLabelBox)
        {
            chosenLabelBox = Rect.Empty;
            if (samples == null || samples.Length == 0)
            {
                return new Point(0, 0);
            }
            if (string.IsNullOrEmpty(labelText))
            {
                return samples[samples.Length / 2];
            }

            double pillW = EstimateEdgeLabelPillWidth(labelText);
            double pillH = 22.0;

            double[] tCandidates = new double[]
            {
                0.50, 0.42, 0.58, 0.34, 0.66, 0.27, 0.73, 0.21, 0.79, 0.16, 0.84
            };
            double[] yNudges = new double[]
            {
                0.0, -13.0, 13.0, -25.0, 25.0, -38.0, 38.0, -52.0, 52.0, -68.0, 68.0, -86.0, 86.0
            };

            Point bestPt = samples[samples.Length / 2];
            Rect bestBox = new Rect(bestPt.X - (pillW * 0.5), bestPt.Y - (pillH * 0.5), pillW, pillH);
            double bestCost = double.MaxValue;

            for (int nIdx = 0; nIdx < yNudges.Length; nIdx++)
            {
                double dy = yNudges[nIdx];
                for (int tIdx = 0; tIdx < tCandidates.Length; tIdx++)
                {
                    int sIdx = (int)Math.Round(WidgetTheme.ClampSafe(tCandidates[tIdx] * (samples.Length - 1), 1, Math.Max(1, samples.Length - 2)));
                    Point basePt = samples[sIdx];
                    Point candPt = new Point(basePt.X, basePt.Y + dy);
                    Rect candBox = new Rect(candPt.X - (pillW * 0.5), candPt.Y - (pillH * 0.5), pillW, pillH);
                    Rect paddedNodeCheck = new Rect(candBox.Left - 5.0, candBox.Top - 4.0, candBox.Width + 10.0, candBox.Height + 8.0);
                    Rect paddedLabelCheck = new Rect(candBox.Left - 4.0, candBox.Top - 3.0, candBox.Width + 8.0, candBox.Height + 6.0);

                    double cost = (Math.Abs(tCandidates[tIdx] - 0.50) * 14.0) + (Math.Abs(dy) * 0.9);
                    bool hardCollision = false;

                    for (int i = 0; i < allNodesAndBanners.Count; i++)
                    {
                        if (paddedNodeCheck.IntersectsWith(allNodesAndBanners[i]))
                        {
                            cost += 50000.0;
                            hardCollision = true;
                        }
                    }

                    for (int i = 0; i < placedLabels.Count; i++)
                    {
                        if (paddedLabelCheck.IntersectsWith(placedLabels[i]))
                        {
                            cost += 25000.0;
                            hardCollision = true;
                        }
                    }

                    // Penalize overlapping unrelated connection polylines
                    if (priorPolylines != null)
                    {
                        for (int pi = 0; pi < priorPolylines.Count; pi++)
                        {
                            if (PolylineIntersectsRect(priorPolylines[pi], candBox))
                            {
                                cost += 180.0;
                            }
                        }
                    }

                    if (cost < bestCost)
                    {
                        bestCost = cost;
                        bestPt = candPt;
                        bestBox = candBox;
                        if (!hardCollision && cost < 20.0)
                        {
                            chosenLabelBox = bestBox;
                            return bestPt;
                        }
                    }
                }
            }

            chosenLabelBox = bestBox;
            return bestPt;
        }

        public static TieredLayoutValidationResult ValidateCompletedLayout(
            IList<TieredLayoutNodeInput> nodes,
            IList<TieredLayoutEdgeInput> edges,
            IDictionary<string, Rect> nodeRects,
            IDictionary<string, string> primaryParentByNode,
            IList<TieredRoutedEdgeOutput> routedEdges)
        {
            TieredLayoutValidationResult res = new TieredLayoutValidationResult
            {
                NodeCount = nodeRects != null ? nodeRects.Count : 0,
                EdgeCount = routedEdges != null ? routedEdges.Count : 0
            };
            if (nodeRects == null || nodeRects.Count == 0) return res;

            List<KeyValuePair<string, Rect>> nodeList = new List<KeyValuePair<string, Rect>>(nodeRects);

            // 1. Check zero overlapping nodes
            for (int i = 0; i < nodeList.Count; i++)
            {
                Rect a = new Rect(nodeList[i].Value.Left + 0.5, nodeList[i].Value.Top + 0.5,
                    Math.Max(1.0, nodeList[i].Value.Width - 1.0), Math.Max(1.0, nodeList[i].Value.Height - 1.0));
                for (int j = i + 1; j < nodeList.Count; j++)
                {
                    if (a.IntersectsWith(nodeList[j].Value))
                    {
                        res.OverlappingNodePairs++;
                        res.ViolationDetails.Add("Node overlap: " + nodeList[i].Key + " vs " + nodeList[j].Key);
                    }
                }
            }

            // 2. Check zero sibling-group interleaving within identical (X-column) lanes
            if (primaryParentByNode != null && nodes != null)
            {
                // Group placed nodes by subcolumn Center-X lane
                Dictionary<int, List<string>> byXCol = new Dictionary<int, List<string>>();
                for (int i = 0; i < nodeList.Count; i++)
                {
                    double centerX = nodeList[i].Value.Left + (nodeList[i].Value.Width * 0.5);
                    int xBucket = (int)Math.Round(centerX / 130.0);
                    List<string> colIds;
                    if (!byXCol.TryGetValue(xBucket, out colIds))
                    {
                        colIds = new List<string>();
                        byXCol[xBucket] = colIds;
                    }
                    colIds.Add(nodeList[i].Key);
                }

                foreach (KeyValuePair<int, List<string>> kv in byXCol)
                {
                    List<string> colIds = kv.Value;
                    if (colIds.Count < 3) continue;
                    colIds.Sort(delegate(string a, string b)
                    {
                        return nodeRects[a].Top.CompareTo(nodeRects[b].Top);
                    });

                    HashSet<string> closedParents = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    string lastPar = null;
                    for (int i = 0; i < colIds.Count; i++)
                    {
                        string par;
                        if (!primaryParentByNode.TryGetValue(colIds[i], out par) || string.IsNullOrEmpty(par)) continue;
                        if (lastPar != null && !string.Equals(par, lastPar, StringComparison.OrdinalIgnoreCase))
                        {
                            closedParents.Add(lastPar);
                            if (closedParents.Contains(par))
                            {
                                res.InterleavedSiblingGroupViolations++;
                                res.ViolationDetails.Add("Interleaved sibling group for parent " + par + " in X-lane");
                            }
                        }
                        lastPar = par;
                    }
                }
            }

            if (routedEdges == null) return res;

            Dictionary<int, TieredLayoutEdgeInput> edgeByIdx = new Dictionary<int, TieredLayoutEdgeInput>();
            if (edges != null)
            {
                for (int i = 0; i < edges.Count; i++)
                {
                    if (edges[i] != null) edgeByIdx[edges[i].EdgeIndex] = edges[i];
                }
            }

            // 3. Check zero connections passing through unrelated nodes & zero label overlaps
            for (int i = 0; i < routedEdges.Count; i++)
            {
                TieredRoutedEdgeOutput re = routedEdges[i];
                TieredLayoutEdgeInput ei;
                edgeByIdx.TryGetValue(re.EdgeIndex, out ei);
                string fromId = ei != null ? ei.FromId : "";
                string toId = ei != null ? ei.ToId : "";

                if (re.SampledPoints != null && re.SampledPoints.Length >= 2)
                {
                    for (int n = 0; n < nodeList.Count; n++)
                    {
                        string nid = nodeList[n].Key;
                        if (string.Equals(nid, fromId, StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(nid, toId, StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }
                        Rect strictInner = new Rect(
                            nodeList[n].Value.Left + 1.5,
                            nodeList[n].Value.Top + 1.5,
                            Math.Max(1.0, nodeList[n].Value.Width - 3.0),
                            Math.Max(1.0, nodeList[n].Value.Height - 3.0));
                        if (PolylineIntersectsRect(re.SampledPoints, strictInner))
                        {
                            res.EdgesThroughUnrelatedNodes++;
                            res.ViolationDetails.Add("Edge " + fromId + "->" + toId + " intersected node " + nid);
                        }
                    }
                }

                if (!re.LabelBox.IsEmpty)
                {
                    Rect strictLbl = new Rect(re.LabelBox.Left + 1.0, re.LabelBox.Top + 1.0,
                        Math.Max(1.0, re.LabelBox.Width - 2.0), Math.Max(1.0, re.LabelBox.Height - 2.0));
                    for (int n = 0; n < nodeList.Count; n++)
                    {
                        if (strictLbl.IntersectsWith(nodeList[n].Value))
                        {
                            res.LabelsOverlappingNodes++;
                            res.ViolationDetails.Add("Label on " + fromId + "->" + toId + " overlapped node " + nodeList[n].Key);
                        }
                    }
                    for (int j = i + 1; j < routedEdges.Count; j++)
                    {
                        if (!routedEdges[j].LabelBox.IsEmpty && strictLbl.IntersectsWith(routedEdges[j].LabelBox))
                        {
                            res.OverlappingLabelPairs++;
                            res.ViolationDetails.Add("Edge labels overlapped between edge #" + re.EdgeIndex + " and #" + routedEdges[j].EdgeIndex);
                        }
                    }
                }

                // Count non-incident edge crossings
                for (int j = i + 1; j < routedEdges.Count; j++)
                {
                    TieredLayoutEdgeInput ej;
                    edgeByIdx.TryGetValue(routedEdges[j].EdgeIndex, out ej);
                    if (ei != null && ej != null)
                    {
                        if (string.Equals(ei.FromId, ej.FromId, StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(ei.ToId, ej.ToId, StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(ei.FromId, ej.ToId, StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(ei.ToId, ej.FromId, StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }
                    }
                    if (PolylinesCross(re.SampledPoints, routedEdges[j].SampledPoints))
                    {
                        res.EdgeCrossingCount++;
                    }
                }
            }

            return res;
        }

        // =========================================================================
        // GEOMETRY PRIMITIVES
        // =========================================================================

        private static List<Rect> BuildInflatedObstacles(List<Rect> obstacles, double pad, Point startPt, Point endPt)
        {
            List<Rect> list = new List<Rect>(obstacles != null ? obstacles.Count : 0);
            if (obstacles == null) return list;
            for (int i = 0; i < obstacles.Count; i++)
            {
                Rect r = obstacles[i];
                Rect inf = new Rect(r.Left - pad, r.Top - pad, r.Width + (pad * 2.0), r.Height + (pad * 2.0));
                if (inf.Contains(startPt) || inf.Contains(endPt))
                {
                    double tight = Math.Min(2.0, pad);
                    inf = new Rect(r.Left - tight, r.Top - tight, r.Width + (tight * 2.0), r.Height + (tight * 2.0));
                }
                list.Add(inf);
            }
            return list;
        }

        private static Rect ComputeHitObstacleHull(
            Point[] pts,
            List<Rect> inflated,
            Point startPt,
            Point endPt,
            out double preferredSign,
            Point midChord,
            Vector unitNormal)
        {
            Rect hull = Rect.Empty;
            double sx = 0.0, sy = 0.0;
            int cnt = 0;
            for (int i = 0; i < inflated.Count; i++)
            {
                if (PolylineIntersectsRect(pts, inflated[i]))
                {
                    if (hull.IsEmpty) hull = inflated[i];
                    else hull.Union(inflated[i]);
                    sx += inflated[i].Left + (inflated[i].Width * 0.5);
                    sy += inflated[i].Top + (inflated[i].Height * 0.5);
                    cnt++;
                }
            }
            if (hull.IsEmpty)
            {
                hull = new Rect(
                    Math.Min(startPt.X, endPt.X),
                    Math.Min(startPt.Y, endPt.Y),
                    Math.Max(10.0, Math.Abs(endPt.X - startPt.X)),
                    Math.Max(10.0, Math.Abs(endPt.Y - startPt.Y)));
            }
            preferredSign = 1.0;
            if (cnt > 0)
            {
                double cx = sx / cnt;
                double cy = sy / cnt;
                double dot = ((cx - midChord.X) * unitNormal.X) + ((cy - midChord.Y) * unitNormal.Y);
                preferredSign = dot > 0.0 ? -1.0 : 1.0;
            }
            return hull;
        }

        private static int CountObstacleHits(Point[] pts, List<Rect> inflated, Rect selfFromInner, Rect selfToInner)
        {
            int hits = 0;
            for (int i = 0; i < inflated.Count; i++)
            {
                if (PolylineIntersectsRect(pts, inflated[i])) hits++;
            }
            // Check inner points (excluding start/end) never loop back inside source or destination card
            if (pts != null && pts.Length > 6)
            {
                for (int p = 3; p < pts.Length - 3; p++)
                {
                    if (selfFromInner.Contains(pts[p]) || selfToInner.Contains(pts[p]))
                    {
                        hits++;
                        break;
                    }
                }
            }
            return hits;
        }

        private static bool PolylineIntersectsRect(Point[] pts, Rect r)
        {
            if (pts == null || pts.Length < 2 || r.IsEmpty) return false;
            for (int i = 0; i < pts.Length - 1; i++)
            {
                if (WidgetTheme.SegmentIntersectsRect(pts[i], pts[i + 1], r)) return true;
            }
            return false;
        }

        private static int CountPolylineCrossings(Point[] candidate, List<Point[]> existing)
        {
            if (candidate == null || existing == null || existing.Count == 0) return 0;
            int c = 0;
            for (int i = 0; i < existing.Count; i++)
            {
                if (PolylinesCross(candidate, existing[i])) c++;
            }
            return c;
        }

        private static bool PolylinesCross(Point[] a, Point[] b)
        {
            if (a == null || b == null || a.Length < 2 || b.Length < 2) return false;
            for (int i = 1; i < a.Length - 2; i++)
            {
                for (int j = 1; j < b.Length - 2; j++)
                {
                    if (SegmentsProperlyCross(a[i], a[i + 1], b[j], b[j + 1])) return true;
                }
            }
            return false;
        }

        private static bool SegmentsProperlyCross(Point p1, Point p2, Point p3, Point p4)
        {
            double d1 = Cross(p4 - p3, p1 - p3);
            double d2 = Cross(p4 - p3, p2 - p3);
            double d3 = Cross(p2 - p1, p3 - p1);
            double d4 = Cross(p2 - p1, p4 - p1);
            return ((d1 > 0 && d2 < 0) || (d1 < 0 && d2 > 0)) &&
                   ((d3 > 0 && d4 < 0) || (d3 < 0 && d4 > 0));
        }

        private static double Cross(Vector a, Vector b)
        {
            return (a.X * b.Y) - (a.Y * b.X);
        }

        private static double ComputeLength(Point[] pts)
        {
            double sum = 0.0;
            for (int i = 0; i + 1 < pts.Length; i++) sum += (pts[i + 1] - pts[i]).Length;
            return sum;
        }

        private static PathGeometry MakeSingleCubicGeometry(Point p0, Point c1, Point c2, Point p3)
        {
            PathFigure fig = new PathFigure { StartPoint = p0, IsClosed = false };
            fig.Segments.Add(new BezierSegment(c1, c2, p3, true));
            PathGeometry g = new PathGeometry();
            g.Figures.Add(fig);
            return g;
        }

        private static PathGeometry MakeTwoCubicGeometry(Point p0, Point s1c1, Point s1c2, Point wp, Point s2c1, Point s2c2, Point p3)
        {
            PathFigure fig = new PathFigure { StartPoint = p0, IsClosed = false };
            fig.Segments.Add(new BezierSegment(s1c1, s1c2, wp, true));
            fig.Segments.Add(new BezierSegment(s2c1, s2c2, p3, true));
            PathGeometry g = new PathGeometry();
            g.Figures.Add(fig);
            return g;
        }

        private static void BuildSmoothWaypointControls(
            Point startPt,
            Point wp,
            Point endPt,
            bool horizontal,
            out Point s1c1,
            out Point s1c2,
            out Point s2c1,
            out Point s2c2)
        {
            Vector tanDir = endPt - startPt;
            if (tanDir.Length < 1.0) tanDir = new Vector(1.0, 0.0);
            else tanDir.Normalize();

            double d1 = Math.Max(20.0, (wp - startPt).Length);
            double d2 = Math.Max(20.0, (endPt - wp).Length);
            double m1 = Math.Min(125.0, d1 * 0.36);
            double m2 = Math.Min(125.0, d2 * 0.36);

            if (horizontal)
            {
                double go1 = wp.X >= startPt.X ? 1.0 : -1.0;
                double go2 = endPt.X >= wp.X ? 1.0 : -1.0;
                s1c1 = new Point(startPt.X + (go1 * Math.Min(105.0, d1 * 0.38)), startPt.Y + ((wp.Y - startPt.Y) * 0.14));
                s2c2 = new Point(endPt.X - (go2 * Math.Min(105.0, d2 * 0.38)), endPt.Y + ((wp.Y - endPt.Y) * 0.14));
            }
            else
            {
                double go1 = wp.Y >= startPt.Y ? 1.0 : -1.0;
                double go2 = endPt.Y >= wp.Y ? 1.0 : -1.0;
                s1c1 = new Point(startPt.X + ((wp.X - startPt.X) * 0.14), startPt.Y + (go1 * Math.Min(95.0, d1 * 0.38)));
                s2c2 = new Point(endPt.X + ((wp.X - endPt.X) * 0.14), endPt.Y - (go2 * Math.Min(95.0, d2 * 0.38)));
            }
            s1c2 = wp - (tanDir * m1);
            s2c1 = wp + (tanDir * m2);
        }

        private static Point[] SampleCubic(Point p0, Point p1, Point p2, Point p3, int steps)
        {
            int n = Math.Max(8, steps);
            Point[] arr = new Point[n + 1];
            for (int i = 0; i <= n; i++)
            {
                double t = i / (double)n;
                double u = 1.0 - t;
                double tt = t * t;
                double uu = u * u;
                arr[i] = new Point(
                    (uu * u * p0.X) + (3.0 * uu * t * p1.X) + (3.0 * u * tt * p2.X) + (tt * t * p3.X),
                    (uu * u * p0.Y) + (3.0 * uu * t * p1.Y) + (3.0 * u * tt * p2.Y) + (tt * t * p3.Y));
            }
            return arr;
        }

        private static Point[] SampleTwoCubics(Point p0, Point a1, Point a2, Point wp, Point b1, Point b2, Point p3, int stepsEach)
        {
            Point[] s1 = SampleCubic(p0, a1, a2, wp, stepsEach);
            Point[] s2 = SampleCubic(wp, b1, b2, p3, stepsEach);
            Point[] res = new Point[s1.Length + s2.Length - 1];
            Array.Copy(s1, 0, res, 0, s1.Length);
            Array.Copy(s2, 1, res, s1.Length, s2.Length - 1);
            return res;
        }

        private static Point[] MergeThree(Point[] s1, Point[] s2, Point[] s3)
        {
            Point[] res = new Point[s1.Length + s2.Length + s3.Length - 2];
            Array.Copy(s1, 0, res, 0, s1.Length);
            Array.Copy(s2, 1, res, s1.Length, s2.Length - 1);
            Array.Copy(s3, 1, res, s1.Length + s2.Length - 1, s3.Length - 1);
            return res;
        }
    }
}
