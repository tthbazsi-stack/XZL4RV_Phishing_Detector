using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.IO;
using System.Threading.Tasks;
using XZL4RV_PhishingDetector.Model;

namespace XZL4RV_PhishingDetector.Logic
{
    public static class CsvService
    {
        public static List<UrlRecord> Load(string path)
        {
            var lines = File.ReadAllLines(path);
            /*
            // ideiglenes „szemét-vágás”: ha a végén csüng sok ';'
            for (int i = 0; i < lines.Length; i++)
                lines[i] = lines[i].Split(";;;;;;;;;;;;;;;;;;;;")[0];
            */
            if (lines.Length == 0) return new List<UrlRecord>();

            var header = SplitCsvLine(lines[0]);
            int urlIndex = GuessUrlColumnIndex(header);

            var list = new List<UrlRecord>();
            foreach (var line in lines.Skip(1))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                var cols = SplitCsvLine(line);
                if (urlIndex < 0 || urlIndex >= cols.Count) continue;

                var raw = (cols[urlIndex] ?? string.Empty)
                          .Trim()
                          .TrimEnd(';', ',', ' ', '\t');

                var feats = FeatureExtractor.Extract(raw);

                
                var (flag, reasons) = RuleEngine.Apply(feats);

                
                string resultDetails = string.Join(",",
                    feats.UrlLength.ToString(),
                    feats.CountDots.ToString(),
                    feats.NumSubdomains.ToString(),
                    feats.UsesHttps ? "HTTPS" : "HTTP",
                    feats.HasIp ? "IP" : "HOSTNAME"
                );

                
                var resultEnum = ComputeResultEnum(flag, reasons);

                list.Add(new UrlRecord
                {
                    RawUrl = raw,
                    Features = feats,
                    IsFlagged = flag,
                    FlagReasons = reasons,
                    Result = resultEnum,     // enum
                    ResultDetails = resultDetails   // szöveg
                });
            }
            return list;
        }

        
        private static ResultType ComputeResultEnum(bool flagged, string reasons)
        {
            if (!flagged) return ResultType.Good;

            var tokens = string.IsNullOrEmpty(reasons)
                ? Array.Empty<string>()
                : reasons.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

            
            var severe = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "ip_in_host","punycode_in_host","shortener_domain","port_non_standard","https_token_in_path"
    };

            var severeCount = tokens.Count(severe.Contains);

            if (severeCount >= 1 || tokens.Length >= 3)
                return ResultType.Bad;

            return ResultType.Suspicious;
        }


        public static void SaveEnriched(string path, IEnumerable<UrlRecord> rows)
        {
            using var sw = new StreamWriter(path, false, Encoding.UTF8);

            string esc(string v) => "\"" + (v ?? "").Replace("\"", "\"\"") + "\"";

            
            sw.WriteLine(string.Join(";",
                "url", "is_flagged", "flag_reasons", "result", "result_details",
                "host", "url_length", "host_length", "path_length",
                "count_dots", "count_slashes", "count_query", "count_at", "count_hyphen",
                "num_digits", "num_subdomains", "uses_https", "has_ip", "suspicious_token_count", "entropy"
            ));

            foreach (var r in rows)
            {
                var f = r.Features;

                sw.WriteLine(string.Join(";",
                    esc(r.RawUrl),
                    r.IsFlagged ? "1" : "0",
                    esc(r.FlagReasons),
                    esc(r.Result.ToString()),
                    esc(r.ResultDetails),
                    esc(f.Host),
                    f.UrlLength, f.HostLength, f.PathLength,
                    f.CountDots, f.CountSlashes, f.CountQuery, f.CountAt, f.CountHyphen,
                    f.NumDigits, f.NumSubdomains,
                    f.UsesHttps ? "1" : "0",
                    f.HasIp ? "1" : "0",
                    f.SuspiciousTokenCount,
                    f.Entropy.ToString(System.Globalization.CultureInfo.InvariantCulture)
                ));
            }
        }


        private static int GuessUrlColumnIndex(IReadOnlyList<string> header)
        {
            var lowered = header.Select(h => h.Trim().ToLowerInvariant()).ToList();
            string[] candidates = { "url", "link", "website", "site", "phishing_url", "phish_url", "address", "website_url", "page", "link_url" };
            for (int i = 0; i < lowered.Count; i++)
                if (candidates.Contains(lowered[i])) return i;

            // fallback: oszlop, ahol a legtöbb "http" van (első 200 sorból)
            return 0;
        }

        private static List<string> SplitCsvLine(string line)
        {
            var res = new List<string>();
            bool inQ = false;
            var cur = new StringBuilder();

            for (int i = 0; i < line.Length; i++)
            {
                var c = line[i];

                if (c == '"')
                {
                    if (inQ && i + 1 < line.Length && line[i + 1] == '"') { cur.Append('"'); i++; }
                    else inQ = !inQ;
                }
                else if ((c == ',' || c == ';') && !inQ)   
                {
                    res.Add(cur.ToString());
                    cur.Clear();
                }
                else cur.Append(c);
            }

            res.Add(cur.ToString());
            return res;
        }
    }

}
