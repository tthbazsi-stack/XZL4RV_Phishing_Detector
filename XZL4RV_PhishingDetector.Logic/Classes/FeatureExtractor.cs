using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using XZL4RV_PhishingDetector.Model;

namespace XZL4RV_PhishingDetector.Logic
{
    public static class FeatureExtractor
    {
        
        private static readonly string[] SuspiciousTokens =
        {
            "login","secure","account","verify","signin","update","confirm","bank","wp-admin","ebayisapi","appleid"
        };
        private static readonly HashSet<string> Shorteners = new(StringComparer.OrdinalIgnoreCase)
        {
            "bit.ly","t.co","goo.gl","ow.ly","is.gd","buff.ly","tinyurl.com","cutt.ly","rebrand.ly","bit.do"
        };
        private static readonly string[] CommonTlds = { ".com", ".net", ".org", ".info", ".biz", ".ru", ".cn", ".tk", ".top", ".icu" };

        public static UrlFeatures Extract(string raw)
        {
            var u = (raw ?? string.Empty).Trim();
            string forParse = u;
            if (!Regex.IsMatch(forParse, @"^[a-zA-Z][a-zA-Z0-9+\-.]*://"))
                forParse = "http://" + forParse;

            Uri? uri = null;
            try { Uri.TryCreate(forParse, UriKind.Absolute, out uri); } catch {  }

            string host = uri?.Host ?? "";
            string path = uri?.AbsolutePath ?? "";
            bool https = string.Equals(uri?.Scheme, "https", StringComparison.OrdinalIgnoreCase);
            if (uri != null)
            {
                host = (uri.Host ?? "").Trim();
                path = (uri.AbsolutePath ?? "");
                https = string.Equals(uri.Scheme, "https", StringComparison.OrdinalIgnoreCase);
            }

            bool hasIp = Regex.IsMatch(host, @"^\d{1,3}(\.\d{1,3}){3}$");
            int numSubdomains = 0;
            if (!string.IsNullOrEmpty(host))
            {
                var parts = host.Split('.', StringSplitOptions.RemoveEmptyEntries);
                numSubdomains = Math.Max(0, parts.Length - 2);
            }

            int digitsUrl = u.Count(char.IsDigit); 
            int digitsHost = host.Count(char.IsDigit);

            bool hasPort = uri?.IsDefaultPort == false;
            int? portNum = hasPort ? uri!.Port : (int?)null;

            bool hasPuny = host.Contains("xn--", StringComparison.OrdinalIgnoreCase);

            
            bool prefixSuffix = false;
            if (!string.IsNullOrEmpty(host))
            {
                var parts = host.Split('.', StringSplitOptions.RemoveEmptyEntries);
                var registrable = parts.Length >= 2 ? parts[^2] : host;
                prefixSuffix = registrable.Contains('-');
            }

            bool tldInPath = CommonTlds.Any(t => path.Contains(t, StringComparison.OrdinalIgnoreCase));
          
            string subdomainText = "";
            if (!string.IsNullOrEmpty(host))
            {
                var parts = host.Split('.', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length > 2) subdomainText = string.Join('.', parts.Take(parts.Length - 2));
            }
            bool tldInSubdomain = CommonTlds.Any(t => subdomainText.Contains(t.TrimStart('.'), StringComparison.OrdinalIgnoreCase));

            bool shortener = Shorteners.Contains(host);
            bool httpsToken = ((uri?.AbsoluteUri?.Contains("https", StringComparison.OrdinalIgnoreCase) ?? false) || raw.Contains("https", StringComparison.OrdinalIgnoreCase)) && !https;

            var f = new UrlFeatures
            {
                Host = host,
                UrlLength = raw.Length,
                HostLength = host.Length,
                PathLength = path?.Length ?? 0,
                CountDots = raw.Count(c => c == '.'),
                CountSlashes = raw.Count(c => c == '/'),
                CountQuery = raw.Count(c => c == '?'),
                CountAt = raw.Count(c => c == '@'),
                CountHyphen = raw.Count(c => c == '-'),
                NumDigits = digitsUrl,
                NumSubdomains = numSubdomains,
                UsesHttps = https,
                HasIp = hasIp,
                SuspiciousTokenCount = SuspiciousTokens.Count(t =>
                    (uri?.AbsoluteUri ?? raw).IndexOf(t, StringComparison.OrdinalIgnoreCase) >= 0),
                Entropy = ShannonEntropy(raw),

                // ÚJ
                HasPort = hasPort,
                PortNumber = portNum,
                HasPunycode = hasPuny,
                PrefixSuffix = prefixSuffix,
                TldInPath = tldInPath,
                TldInSubdomain = tldInSubdomain,
                ShorteningService = shortener,
                HttpsToken = httpsToken,
                RatioDigitsUrl = raw.Length > 0 ? (double)digitsUrl / raw.Length : 0.0,
                RatioDigitsHost = host.Length > 0 ? (double)digitsHost / host.Length : 0.0,
                RandomDomain = false // ezt Entropy alapján
            };

            return f;
        }

        private static double ShannonEntropy(string s)
        {
            if (string.IsNullOrEmpty(s)) return 0;
            var groups = s.GroupBy(c => c).Select(g => (double)g.Count() / s.Length);
            return groups.Sum(p => -p * Math.Log(p, 2));
        }
    }

}
