using Microsoft.Win32;
using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text;
using System.Threading.Tasks;
using System.Windows;
using XZL4RV_PhishingDetector.Logic;
using XZL4RV_PhishingDetector.Model;
using System.Text.Json;
using System.ComponentModel.DataAnnotations;

namespace XZL4RV_PhishingDetector.View
{
    public class MainViewModel : INotifyPropertyChanged
    {
        public ObservableCollection<UrlRecord> Rows { get; } = new();

        public RelayCommand OpenDetectCommand { get; }

        private UrlRecord? _selectedRow;
        public UrlRecord? SelectedRow
        {
            get => _selectedRow;
            set { _selectedRow = value; OnPropertyChanged(); OpenDetailCommand.RaiseCanExecuteChanged(); }
        }

        private string _status = "Készen áll.";
        public string Status { get => _status; set { _status = value; OnPropertyChanged(); } }

        public string DatasetInfo
            => HasData ? $"Sorok: {Rows.Count}" : "Nincs betöltött adat.";

        private string _inputUrl = "";
        public string InputUrl { get => _inputUrl; set { _inputUrl = value; OnPropertyChanged(); } }

        private string _detectResult = "—";
        public string DetectResult { get => _detectResult; set { _detectResult = value; OnPropertyChanged(); } }

        private string _detectReasons = "—";
        public string DetectReasons { get => _detectReasons; set { _detectReasons = value; OnPropertyChanged(); } }



        public bool HasData => Rows.Count > 0;

        public RelayCommand LoadCsvCommand { get; }
        public RelayCommand ExportCsvCommand { get; }
        public RelayCommand DetectSingleUrlCommand { get; }
        public RelayCommand OpenDetailCommand { get; }

        public RelayCommand ExportJsonCommand { get; }

        public MainViewModel()
        {
            LoadCsvCommand = new RelayCommand(LoadCsv);
            ExportCsvCommand = new RelayCommand(ExportCsv, () => HasData);
            ExportJsonCommand = new RelayCommand(ExportJson, () => HasData); 
            DetectSingleUrlCommand = new RelayCommand(DetectSingleUrl);
            OpenDetailCommand = new RelayCommand(OpenDetail, () => !string.IsNullOrEmpty(Status));
            OpenDetectCommand = new RelayCommand(OpenDetectWindow);
        }

        private void LoadCsv()
        {
            var dlg = new OpenFileDialog
            {
                Filter = "CSV fájlok (*.csv)|*.csv|Minden fájl (*.*)|*.*",
                Title = "CSV betöltése"
            };
            if (dlg.ShowDialog() == true)
            {
                try
                {
                    Rows.Clear();
                    var loaded = CsvService.Load(dlg.FileName);
                    foreach (var r in loaded) Rows.Add(r);
                    OnPropertyChanged(nameof(HasData));
                    OnPropertyChanged(nameof(DatasetInfo));
                    ExportCsvCommand.RaiseCanExecuteChanged();
                    Status = $"Betöltve: {Path.GetFileName(dlg.FileName)} ({Rows.Count} sor).";
                }
                catch (Exception ex)
                {
                    MessageBox.Show("Betöltési hiba: " + ex.Message, "Hiba", MessageBoxButton.OK, MessageBoxImage.Error);
                }
                ExportJsonCommand.RaiseCanExecuteChanged();
            }
        }

        private void ExportCsv()
        {
            var dlg = new SaveFileDialog
            {
                Filter = "CSV fájlok (*.csv)|*.csv",
                FileName = "phishing_with_features.csv",
                Title = "Gazdagított CSV mentése"
            };
            if (dlg.ShowDialog() == true)
            {
                try
                {
                    CsvService.SaveEnriched(dlg.FileName, Rows);
                    Status = $"Mentve: {dlg.FileName}";
                }
                catch (Exception ex)
                {
                    MessageBox.Show("Mentési hiba: " + ex.Message, "Hiba", MessageBoxButton.OK, MessageBoxImage.Error);
                }
            }
        }
        private void ExportJson()
        {
            var selected = Rows.Where(r => r.IsFlagged).ToList();
            if (selected.Count == 0)
            {
                MessageBox.Show("Nincs Flagged sor az export táblázatban", "Információ", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }
            var payload = selected.Select(r => new
            {
                url = r.RawUrl,
                flagged = r.IsFlagged,
                reason = string.Join(",", new[]
                {
                    r.Features.UrlLength.ToString(),
                    r.Features.CountDots.ToString(),
                    r.Features.NumSubdomains.ToString(),
                    r.Features.UsesHttps ? "HTTPS" : "HTTP",
                    r.Features.HasIp ? "IP" : "HOSTNAME"
                })
            }).ToList();

            var dlg = new SaveFileDialog
            {
                Filter = "JSON fájlok(*.json)|*.json",
                FileName = "phising_flagged_export.json",
                Title = "JSON exportálása"
            };

            if (dlg.ShowDialog () == true)
            {
                try
                {
                    var options = new JsonSerializerOptions { WriteIndented = true };
                    var json = JsonSerializer.Serialize(payload, options);
                    File.WriteAllText(dlg.FileName, json);
                    Status = $"JSON exportálva: {dlg.FileName}({selected.Count} sor).";

                }
                catch(Exception ex)
                {
                    MessageBox.Show("JSON export hiba: " + ex.Message, "Hiba", MessageBoxButton.OK, MessageBoxImage.Error);
                }
            }

        }
        private void DetectSingleUrl()
        {
            try
            {
                var feats = FeatureExtractor.Extract(InputUrl ?? "");
                var (flag, reasons) = RuleEngine.Apply(feats);

                ResultType result = flag ? ResultType.Bad : ResultType.Good; 

                switch (result)
                {
                    case ResultType.Bad:
                        DetectResult = "PHISHING (szabályok szerint)";
                        break;
                    case ResultType.Suspicious:
                        DetectResult = "Gyanús (szabályok szerint)";
                        break;
                    case ResultType.Good:
                        DetectResult = "Nem gyanús (a jelenlegi szabályok szerint)";
                        break;
                }

                DetectReasons = string.IsNullOrEmpty(reasons) ? "—" : reasons;
            }
            catch (Exception ex)
            {
                DetectResult = "Hiba történt az ellenőrzés során.";
                DetectReasons = ex.Message;
            }
        }

        private void OpenDetail()
        {
            
            if (SelectedRow != null)
            {
                InputUrl = SelectedRow.RawUrl;
                DetectSingleUrl(); 
            }

            var win = new DetectWindow
            {
                Owner = System.Windows.Application.Current.MainWindow,
                DataContext = this 
            };
            win.ShowDialog();
        }
        private void OpenDetectWindow()
        {
            var win = new DetectWindow
            {
                Owner = System.Windows.Application.Current.MainWindow,
                DataContext = this
            };
            win.ShowDialog();
        }

        public event PropertyChangedEventHandler? PropertyChanged;
        private void OnPropertyChanged([CallerMemberName] string? p = null)
            => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(p));
    }

}
