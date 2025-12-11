namespace XZL4RV_PhishingDetector.Model
{
    public enum ResultType
    {
        Bad = -1,
        Suspicious = 0,
        Good = 1,
    }

    public class UrlRecord
    {
        public string RawUrl { get; set; } = "";
        public UrlFeatures Features { get; set; } = new();
        public bool IsFlagged { get; set; }
        public string FlagReasons { get; set; } = "";
        public ResultType Result { get; set; }
        public string ResultDetails { get; set; } = "";
    }
}
