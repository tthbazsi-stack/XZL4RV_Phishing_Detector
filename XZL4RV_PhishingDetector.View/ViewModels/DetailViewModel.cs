using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using XZL4RV_PhishingDetector.Model;

namespace XZL4RV_PhishingDetector.View
{
    public class DetailViewModel
    {
        public string RawUrl { get; }
        public UrlFeatures Features { get; }
        public bool IsFlagged { get; }
        public string FlagReasons { get; }

        public DetailViewModel(UrlRecord r)
        {
            RawUrl = r.RawUrl;
            Features = r.Features;
            IsFlagged = r.IsFlagged;
            FlagReasons = r.FlagReasons;
        }
    }
}
