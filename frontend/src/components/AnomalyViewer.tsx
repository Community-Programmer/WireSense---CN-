import { useState, useEffect } from 'react';
import { AlertTriangle, Filter, ChevronDown, ChevronUp } from 'lucide-react';
import apiService from '../services/api';

interface Anomaly {
  severity: string;
  type: string;
  description: string;
  source?: string;
  destination?: string;
  protocol?: string;
  timestamp?: string;
}

export default function AnomalyViewer() {
  const [anomalies, setAnomalies] = useState<Anomaly[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedSeverity, setSelectedSeverity] = useState<string>('ALL');
  const [expandedIndex, setExpandedIndex] = useState<number | null>(null);

  useEffect(() => {
    loadAnomalies();
  }, [selectedSeverity]);

  const loadAnomalies = async () => {
    setLoading(true);
    try {
      const response = await apiService.getAnomalies(
        selectedSeverity !== 'ALL' ? selectedSeverity : undefined
      );
      
      if (response.success) {
        setAnomalies(response.anomalies || []);
      }
    } catch (err) {
      console.error('Failed to load anomalies:', err);
    } finally {
      setLoading(false);
    }
  };

  const getSeverityColor = (severity: string) => {
    const colors: Record<string, string> = {
      CRITICAL: 'bg-red-100 border-red-300 text-red-800',
      HIGH: 'bg-orange-100 border-orange-300 text-orange-800',
      MEDIUM: 'bg-blue-100 border-blue-300 text-blue-800',
      LOW: 'bg-green-100 border-green-300 text-green-800',
    };
    return colors[severity] || 'bg-gray-100 border-gray-300 text-gray-800';
  };

  const getSeverityBadge = (severity: string) => {
    const colors: Record<string, string> = {
      CRITICAL: 'bg-red-500 text-white',
      HIGH: 'bg-orange-500 text-white',
      MEDIUM: 'bg-blue-500 text-white',
      LOW: 'bg-green-500 text-white',
    };
    return colors[severity] || 'bg-gray-500 text-white';
  };

  if (loading) {
    return (
      <div className="bg-white rounded-lg shadow-md p-8 text-center">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-600 mx-auto mb-4" />
        <p className="text-gray-600">Loading anomalies...</p>
      </div>
    );
  }

  return (
    <div className="bg-white rounded-lg shadow-md p-6">
      <div className="flex items-center justify-between mb-6">
        <div className="flex items-center">
          <AlertTriangle className="w-6 h-6 text-orange-500 mr-2" />
          <h2 className="text-2xl font-bold text-gray-800">Detected Anomalies</h2>
        </div>
        
        <div className="flex items-center space-x-2">
          <Filter className="w-5 h-5 text-gray-500" />
          <select
            value={selectedSeverity}
            onChange={(e) => setSelectedSeverity(e.target.value)}
            className="px-3 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent"
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>
        </div>
      </div>

      {anomalies.length === 0 ? (
        <div className="text-center py-8">
          <AlertTriangle className="w-16 h-16 mx-auto mb-4 text-gray-400" />
          <p className="text-gray-600">No anomalies found</p>
        </div>
      ) : (
        <div className="space-y-3">
          {anomalies.map((anomaly, index) => (
            <div
              key={index}
              className={`border rounded-lg p-4 transition-all ${getSeverityColor(anomaly.severity)}`}
            >
              <div
                className="flex items-start justify-between cursor-pointer"
                onClick={() => setExpandedIndex(expandedIndex === index ? null : index)}
              >
                <div className="flex-1">
                  <div className="flex items-center space-x-3 mb-2">
                    <span className={`px-3 py-1 rounded-full text-xs font-semibold ${getSeverityBadge(anomaly.severity)}`}>
                      {anomaly.severity}
                    </span>
                    <span className="font-medium text-gray-800">{anomaly.type}</span>
                  </div>
                  <p className="text-gray-700">{anomaly.description}</p>
                </div>
                
                <button className="ml-4 text-gray-600 hover:text-gray-800">
                  {expandedIndex === index ? (
                    <ChevronUp className="w-5 h-5" />
                  ) : (
                    <ChevronDown className="w-5 h-5" />
                  )}
                </button>
              </div>

              {expandedIndex === index && (
                <div className="mt-4 pt-4 border-t border-gray-300 space-y-2">
                  {anomaly.protocol && (
                    <div className="flex">
                      <span className="font-medium text-gray-700 w-24">Protocol:</span>
                      <span className="text-gray-600">{anomaly.protocol}</span>
                    </div>
                  )}
                  {anomaly.source && (
                    <div className="flex">
                      <span className="font-medium text-gray-700 w-24">Source:</span>
                      <span className="text-gray-600 font-mono text-sm">{anomaly.source}</span>
                    </div>
                  )}
                  {anomaly.destination && (
                    <div className="flex">
                      <span className="font-medium text-gray-700 w-24">Destination:</span>
                      <span className="text-gray-600 font-mono text-sm">{anomaly.destination}</span>
                    </div>
                  )}
                  {anomaly.timestamp && (
                    <div className="flex">
                      <span className="font-medium text-gray-700 w-24">Timestamp:</span>
                      <span className="text-gray-600 text-sm">{anomaly.timestamp}</span>
                    </div>
                  )}
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
