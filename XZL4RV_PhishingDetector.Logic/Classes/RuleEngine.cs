using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using XZL4RV_PhishingDetector.Model;

namespace XZL4RV_PhishingDetector.Logic
{
    public static class RuleEngine
    {
        public static (bool isFlagged, string reasons) Apply(UrlFeatures f)
        {
            var reasons = new StringBuilder();
            void Add(string r) { if (reasons.Length > 0) reasons.Append(';'); reasons.Append(r); }

            // Meglévők
            if (f.HasIp) Add("ip_in_host");
            if (f.CountAt > 0) Add("contains_at_sign");
            if (f.SuspiciousTokenCount >= 2) Add("multiple_suspicious_tokens");
            if (f.NumSubdomains >= 4) Add("many_subdomains");
            if (f.UrlLength > 90) Add("long_url");          
            if (f.CountDots > 5) Add("many_dots");
            if (!f.UsesHttps && f.SuspiciousTokenCount >= 1) Add("http_and_suspicious_token");

            // ÚJ – URL logika
            if (f.HasPort && f.PortNumber is int p && p != 80 && p != 443) Add("port_non_standard");
            if (f.HasPunycode) Add("punycode_in_host");
            if (f.PrefixSuffix) Add("prefix_suffix");
            if (f.TldInPath) Add("tld_in_path");
            if (f.TldInSubdomain) Add("tld_in_subdomain");
            if (f.ShorteningService) Add("shortener_domain");
            if (f.HttpsToken) Add("https_token_in_path");
            if (f.RatioDigitsUrl > 0.15 || f.RatioDigitsHost > 0.10) Add("digit_ratio_high");
            if (f.Entropy > 3.9) Add("random_looking_host"); 

            
            if (f.UrlLength > 120) Add("very_long_url");

            var reasonsStr = reasons.ToString();
            return (!string.IsNullOrEmpty(reasonsStr), reasonsStr);
        }
    }

}
