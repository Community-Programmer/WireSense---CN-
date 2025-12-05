import { Download, FileText } from 'lucide-react';
import apiService from '../services/api';

export default function ReportDownload() {
  const handleDownloadHTML = () => {
    apiService.downloadHtmlReport();
  };

  const handleDownloadJSON = () => {
    apiService.downloadJsonReport();
  };

  return (
    <div className="bg-white rounded-lg shadow-md p-6">
      <h2 className="text-2xl font-bold text-gray-800 mb-4">Download Reports</h2>
      <p className="text-gray-600 mb-6">
        Export detailed analysis reports in HTML or JSON format
      </p>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <button
          onClick={handleDownloadHTML}
          className="flex items-center justify-center space-x-3 bg-blue-600 hover:bg-blue-700 text-white font-medium py-3 px-6 rounded-lg transition-colors"
        >
          <FileText className="w-5 h-5" />
          <span>Download HTML Report</span>
          <Download className="w-5 h-5" />
        </button>

        <button
          onClick={handleDownloadJSON}
          className="flex items-center justify-center space-x-3 bg-green-600 hover:bg-green-700 text-white font-medium py-3 px-6 rounded-lg transition-colors"
        >
          <FileText className="w-5 h-5" />
          <span>Download JSON Report</span>
          <Download className="w-5 h-5" />
        </button>
      </div>
    </div>
  );
}
