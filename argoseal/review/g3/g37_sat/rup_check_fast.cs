// Fast independent RUP checker for DRUP proof additions.
// Deletions are ignored (a growing database only strengthens RUP).  No SAT
// solver is used: this is a standalone watched-literal unit-propagator.
// Compile with Windows .NET Framework csc.exe.  C# 5 syntax only.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;

class RupCheckFast
{
    sealed class ClauseCmp : IEqualityComparer<int[]>
    {
        public bool Equals(int[] a, int[] b)
        {
            if (ReferenceEquals(a, b)) return true;
            if (a == null || b == null || a.Length != b.Length) return false;
            for (int i = 0; i < a.Length; i++) if (a[i] != b[i]) return false;
            return true;
        }
        public int GetHashCode(int[] a)
        {
            unchecked
            {
                int h = 17;
                for (int i = 0; i < a.Length; i++) h = h * 486187739 + a[i];
                return h;
            }
        }
    }

    int nvars;
    readonly List<int[]> clauses = new List<int[]>();
    readonly List<bool> deleted = new List<bool>();
    readonly Dictionary<int[], Stack<int>> clauseIds =
        new Dictionary<int[], Stack<int>>(new ClauseCmp());
    List<int>[] watches;
    int[] assign;
    int[] trail;
    int trailCount;
    int qhead;
    bool unsatByProp;
    bool baseFatal;

    static int Abs(int x) { return x < 0 ? -x : x; }
    static int[] SortedKey(int[] c)
    {
        int[] k = (int[])c.Clone();
        Array.Sort(k);
        return k;
    }
    void RegisterClause(int ci, int[] c)
    {
        int[] k = SortedKey(c);
        Stack<int> st;
        if (!clauseIds.TryGetValue(k, out st))
        {
            st = new Stack<int>();
            clauseIds[k] = st;
        }
        st.Push(ci);
    }
    bool DeleteClause(int[] c)
    {
        if (c.Length < 2) return false;  // Keep unit assignments (stronger DB is sound).
        Stack<int> st;
        if (!clauseIds.TryGetValue(SortedKey(c), out st)) return false;
        while (st.Count > 0)
        {
            int ci = st.Pop();
            if (!deleted[ci])
            {
                deleted[ci] = true;
                return true;
            }
        }
        return false;
    }
    int Widx(int lit) { return (Abs(lit) << 1) | (lit > 0 ? 0 : 1); }
    int Value(int lit) { int a = assign[Abs(lit)]; return lit > 0 ? a : -a; }

    bool Enqueue(int lit)
    {
        int v = Abs(lit);
        int a = lit > 0 ? 1 : -1;
        if (assign[v] == 0)
        {
            assign[v] = a;
            trail[trailCount++] = lit;
            return true;
        }
        return assign[v] == a;
    }

    void AddBaseClause(int[] c)
    {
        if (baseFatal) return;
        if (c.Length == 0)
        {
            baseFatal = true;
            return;
        }
        if (c.Length == 1)
        {
            if (!Enqueue(c[0])) baseFatal = true;
            return;
        }
        int ci = clauses.Count;
        clauses.Add(c);
        deleted.Add(false);
        RegisterClause(ci, c);
        watches[Widx(c[0])].Add(ci);
        watches[Widx(c[1])].Add(ci);
    }

    void AddProofClause(int[] c)
    {
        if (c.Length == 0)
        {
            unsatByProp = true;
            return;
        }
        if (c.Length == 1)
        {
            if (!Enqueue(c[0])) unsatByProp = true;
            return;
        }
        int ci = clauses.Count;
        clauses.Add(c);
        deleted.Add(false);
        RegisterClause(ci, c);
        watches[Widx(c[0])].Add(ci);
        watches[Widx(c[1])].Add(ci);
    }

    bool Propagate()
    {
        while (qhead < trailCount)
        {
            int p = trail[qhead++];
            int falseLit = -p;
            List<int> ws = watches[Widx(falseLit)];
            int i = 0;
            while (i < ws.Count)
            {
                int ci = ws[i];
                if (deleted[ci])
                {
                    ws[i] = ws[ws.Count - 1];
                    ws.RemoveAt(ws.Count - 1);
                    continue;
                }
                int[] c = clauses[ci];
                if (c.Length < 2)
                {
                    ws[i] = ws[ws.Count - 1];
                    ws.RemoveAt(ws.Count - 1);
                    continue;
                }
                if (c[1] != falseLit)
                {
                    if (c[0] == falseLit)
                    {
                        int tmp = c[0];
                        c[0] = c[1];
                        c[1] = tmp;
                    }
                    else
                    {
                        // Stale watch entry; this should not happen.
                        ws[i] = ws[ws.Count - 1];
                        ws.RemoveAt(ws.Count - 1);
                        continue;
                    }
                }
                int other = c[0];
                int oval = Value(other);
                if (oval == 1)
                {
                    i++;
                    continue;
                }
                bool found = false;
                for (int k = 2; k < c.Length; k++)
                {
                    int x = c[k];
                    if (Value(x) != -1)
                    {
                        c[1] = x;
                        c[k] = falseLit;
                        watches[Widx(x)].Add(ci);
                        ws[i] = ws[ws.Count - 1];
                        ws.RemoveAt(ws.Count - 1);
                        found = true;
                        break;
                    }
                }
                if (found) continue;
                if (oval == -1) return false;
                if (!Enqueue(other)) return false;
                i++;
            }
        }
        return true;
    }

    bool CheckAndAdd(int[] c)
    {
        int mark = trailCount;
        bool conflict = false;
        for (int j = 0; j < c.Length; j++)
        {
            if (!Enqueue(-c[j]))
            {
                conflict = true;
                break;
            }
        }
        if (!conflict) conflict = !Propagate();
        for (int j = trailCount - 1; j >= mark; j--)
            assign[Abs(trail[j])] = 0;
        trailCount = mark;
        qhead = mark;
        if (!conflict) return false;
        AddProofClause(c);
        if (!unsatByProp && c.Length > 0)
        {
            if (!Propagate()) unsatByProp = true;
        }
        return true;
    }

    static string JsonEscape(string s)
    {
        if (s == null) return "";
        StringBuilder b = new StringBuilder();
        foreach (char ch in s)
        {
            if (ch == '\\') b.Append("\\\\");
            else if (ch == '"') b.Append("\\\"");
            else if (ch == '\n') b.Append("\\n");
            else if (ch == '\r') b.Append("\\r");
            else if (ch == '\t') b.Append("\\t");
            else if (ch < 32) b.Append(' ');
            else b.Append(ch);
        }
        return b.ToString();
    }

    static bool TryParseToken(string line, ref int pos, out int val)
    {
        val = 0;
        int len = line.Length;
        while (pos < len && (line[pos] == ' ' || line[pos] == '\t' || line[pos] == '\r')) pos++;
        if (pos >= len) return false;
        int sign = 1;
        if (line[pos] == '-') { sign = -1; pos++; }
        else if (line[pos] == '+') pos++;
        if (pos >= len || line[pos] < '0' || line[pos] > '9') return false;
        long x = 0;
        while (pos < len && line[pos] >= '0' && line[pos] <= '9')
        {
            x = x * 10 + (line[pos] - '0');
            pos++;
        }
        val = sign * (int)x;
        return true;
    }

    int Run(string cnfPath, string proofPath)
    {
        Stopwatch sw = Stopwatch.StartNew();
        StreamReader sr = new StreamReader(cnfPath, Encoding.ASCII, false, 1 << 20);
        string line;
        bool foundHeader = false;
        while ((line = sr.ReadLine()) != null)
        {
            if (line.Length == 0) continue;
            if (line[0] == 'c') continue;
            if (line[0] == 'p')
            {
                string[] parts = line.Split(new char[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                nvars = int.Parse(parts[2], CultureInfo.InvariantCulture);
                foundHeader = true;
                break;
            }
        }
        if (!foundHeader)
        {
            sr.Close();
            Console.Error.WriteLine("ERROR: no p cnf header");
            return 2;
        }
        watches = new List<int>[2 * (nvars + 2)];
        for (int i = 0; i < watches.Length; i++) watches[i] = new List<int>();
        assign = new int[nvars + 2];
        trail = new int[nvars + 2];
        trailCount = 0;
        qhead = 0;
        List<int> cur = new List<int>(32);
        int baseClauses = 0;
        while ((line = sr.ReadLine()) != null)
        {
            if (line.Length == 0) continue;
            if (line[0] == 'c' || line[0] == '%') continue;
            int pos = 0;
            int val;
            while (TryParseToken(line, ref pos, out val))
            {
                if (val == 0)
                {
                    AddBaseClause(cur.ToArray());
                    cur.Clear();
                    baseClauses++;
                    if (baseFatal) break;
                }
                else cur.Add(val);
            }
            if (baseFatal) break;
        }
        sr.Close();
        bool baseOk = !baseFatal;
        if (baseOk)
        {
            if (!Propagate()) baseOk = false;
        }
        if (!baseOk)
        {
            unsatByProp = true;
            double secs0 = sw.Elapsed.TotalSeconds;
            WriteJson(cnfPath, proofPath, baseClauses, baseOk, true, 0, 0, 0, 0,
                      true, secs0, "base formula already UNSAT under unit propagation", true, 0, 0);
            return 0;
        }

        long linesRead = 0, additions = 0, deletions = 0, deletionsApplied = 0,
             deletionsUnknown = 0, rupChecked = 0;
        bool emptyDerived = false;
        string error = "";
        StreamReader pr = new StreamReader(proofPath, Encoding.ASCII, false, 1 << 20);
        try
        {
            while ((line = pr.ReadLine()) != null)
            {
                linesRead++;
                if (line.Length == 0) continue;
                if (line[0] == 'c') continue;
                if (line[0] == 'd')
                {
                    deletions++;
                    int dpos = 1;
                    int dval;
                    cur.Clear();
                    while (TryParseToken(line, ref dpos, out dval))
                    {
                        if (dval == 0) break;
                        cur.Add(dval);
                    }
                    if (cur.Count >= 2)
                    {
                        if (DeleteClause(cur.ToArray())) deletionsApplied++;
                        else deletionsUnknown++;
                    }
                    continue;
                }
                int pos = 0;
                int val;
                cur.Clear();
                bool sawZero = false;
                while (TryParseToken(line, ref pos, out val))
                {
                    if (val == 0) { sawZero = true; break; }
                    cur.Add(val);
                }
                if (!sawZero)
                {
                    error = "unparsable or non-0-terminated proof line " + linesRead.ToString(CultureInfo.InvariantCulture);
                    break;
                }
                additions++;
                rupChecked++;
                int[] c = cur.ToArray();
                if (!CheckAndAdd(c))
                {
                    error = "clause at proof line " + linesRead.ToString(CultureInfo.InvariantCulture) + " is NOT RUP";
                    break;
                }
                if (c.Length == 0)
                {
                    emptyDerived = true;
                    break;
                }
                if (unsatByProp)
                {
                    emptyDerived = true;
                    break;
                }
                if ((additions % 200000) == 0)
                {
                    Console.Error.WriteLine("progress lines=" + linesRead.ToString(CultureInfo.InvariantCulture)
                        + " additions=" + additions.ToString(CultureInfo.InvariantCulture)
                        + " elapsed=" + sw.Elapsed.TotalSeconds.ToString("0.0", CultureInfo.InvariantCulture));
                    Console.Error.Flush();
                }
            }
        }
        catch (Exception ex)
        {
            error = "exception: " + ex.Message;
        }
        finally
        {
            pr.Close();
        }
        double secs = sw.Elapsed.TotalSeconds;
        bool pass = emptyDerived && error.Length == 0;
        WriteJson(cnfPath, proofPath, baseClauses, baseOk, false, linesRead, additions, deletions,
                  rupChecked, emptyDerived, secs, error, pass, deletionsApplied, deletionsUnknown);
        return pass ? 0 : 1;
    }

    void WriteJson(string cnf, string proof, int baseClauses, bool baseOk, bool baseUpUnsat,
                   long linesRead, long additions, long deletions, long rupChecked,
                   bool emptyDerived, double secs, string error, bool pass,
                   long deletionsApplied, long deletionsUnknown)
    {
        int idx = proof.LastIndexOfAny(new char[] { '/', '\\' });
        string proofName = idx >= 0 ? proof.Substring(idx + 1) : proof;
        StringBuilder b = new StringBuilder();
        b.Append("{\n");
        b.Append("  \"cnf\": \"" + JsonEscape(cnf) + "\",\n");
        b.Append("  \"proof\": \"" + JsonEscape(proof) + "\",\n");
        b.Append("  \"proof_file\": \"" + JsonEscape(proofName) + "\",\n");
        b.Append("  \"nvars\": " + nvars.ToString(CultureInfo.InvariantCulture) + ",\n");
        b.Append("  \"base_clauses\": " + baseClauses.ToString(CultureInfo.InvariantCulture) + ",\n");
        b.Append("  \"base_ok\": " + (baseOk ? "true" : "false") + ",\n");
        b.Append("  \"base_unsat_by_unit_propagation\": " + (baseUpUnsat ? "true" : "false") + ",\n");
        b.Append("  \"lines_read\": " + linesRead.ToString(CultureInfo.InvariantCulture) + ",\n");
        b.Append("  \"additions\": " + additions.ToString(CultureInfo.InvariantCulture) + ",\n");
        b.Append("  \"deletions_ignored\": " + deletions.ToString(CultureInfo.InvariantCulture) + ",\n");
        b.Append("  \"deletions_applied\": " + deletionsApplied.ToString(CultureInfo.InvariantCulture) + ",\n");
        b.Append("  \"deletions_unknown\": " + deletionsUnknown.ToString(CultureInfo.InvariantCulture) + ",\n");
        b.Append("  \"rup_checked\": " + rupChecked.ToString(CultureInfo.InvariantCulture) + ",\n");
        b.Append("  \"empty_clause_derived\": " + (emptyDerived ? "true" : "false") + ",\n");
        b.Append("  \"unsat_by_unit_propagation\": " + (unsatByProp ? "true" : "false") + ",\n");
        b.Append("  \"error\": \"" + JsonEscape(error) + "\",\n");
        b.Append("  \"seconds\": " + secs.ToString("0.00", CultureInfo.InvariantCulture) + ",\n");
        b.Append("  \"pass\": " + (pass ? "true" : "false") + "\n");
        b.Append("}\n");
        string outp = proof + ".fastrup.json";
        File.WriteAllText(outp, b.ToString(), new UTF8Encoding(false));
        Console.WriteLine(b.ToString());
    }

    static int Main(string[] args)
    {
        string cnf = null, proof = null;
        for (int i = 0; i < args.Length; i++)
        {
            if (args[i] == "--cnf" && i + 1 < args.Length) cnf = args[++i];
            else if (args[i] == "--proof" && i + 1 < args.Length) proof = args[++i];
        }
        if (cnf == null || proof == null)
        {
            Console.Error.WriteLine("usage: rup_check_fast.exe --cnf FILE --proof FILE");
            return 2;
        }
        try
        {
            return new RupCheckFast().Run(cnf, proof);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("FATAL: " + ex.ToString());
            return 2;
        }
    }
}
