using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace XZL4RV_PhishingDetector.Model
{
    public class UrlFeatures
    {
        public string Host { get; set; } = "";
        public int UrlLength { get; set; }
        public int HostLength { get; set; }
        public int PathLength { get; set; }
        public int CountDots { get; set; }
        public int CountSlashes { get; set; }
        public int CountQuery { get; set; }
        public int CountAt { get; set; }
        public int CountHyphen { get; set; }
        public int NumDigits { get; set; }
        public int NumSubdomains { get; set; }
        public bool UsesHttps { get; set; }
        public bool HasIp { get; set; }
        public int SuspiciousTokenCount { get; set; }
        public double Entropy { get; set; }

        public int CountSlash { get; set; }
        public int CountQuestion { get; set; }      
        public int CountAnd { get; set; }           
        public int CountOr { get; set; }            
        public int CountEq { get; set; }            
        public int CountUnderscore { get; set; }    
        public int CountTilde { get; set; }         
        public int CountPercent { get; set; }      
        public int CountStar { get; set; }          
        public int CountColon { get; set; }        
        public int CountComma { get; set; }         
        

        public bool HasPort { get; set; }
        public int? PortNumber { get; set; }
        public bool HasPunycode { get; set; }
        public bool PrefixSuffix { get; set; }
        public bool TldInPath { get; set; }
        public bool TldInSubdomain { get; set; }
        public bool ShorteningService { get; set; }
        public bool HttpsToken { get; set; }
        public double RatioDigitsUrl { get; set; }
        public double RatioDigitsHost { get; set; }
        public bool RandomDomain { get; set; }
    }

}
