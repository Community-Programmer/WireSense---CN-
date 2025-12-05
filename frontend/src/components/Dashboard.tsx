import { useEffect, useState } from 'react';
import { Activity, AlertTriangle, Package, Network } from 'lucide-react';
import { PieChart, Pie, Cell, ResponsiveContainer, Legend, Tooltip } from 'recharts';
import apiService from '../services/api';
import type { AnalysisSummary } from '../services/api';

interface DashboardProps {
  summary: AnalysisSummary | null;
}

const COLORS = ['#3B82F6', '#10B981', '#F59E0B', '#EF4444', '#8B5CF6', '#EC4899'];

export default function Dashboard({ summary }: DashboardProps) {
  const [protocols, setProtocols] = useState<any>(null);
  const [anomalies, setAnomalies] = useState<any>(null);

  useEffect(() => {
    if (summary) {
      loadAdditionalData();
    }
  }, [summary]);

  const loadAdditionalData = async () => {
    try {
      const [protocolsData, anomaliesData] = await Promise.all([
        apiService.getProtocols(),
        apiService.getAnomalies(),
      ]);
      
      if (protocolsData.success) {
        setProtocols(protocolsData.protocols);
      }
      
      if (anomaliesData.success) {
        setAnomalies(anomaliesData.anomalies);
      }
    } catch (err) {
      console.error('Failed to load additional data:', err);
    }
  };

  if (!summary) {
    return (
      <div className="bg-white rounded-lg shadow-md p-8 text-center">
        <Activity className="w-16 h-16 mx-auto mb-4 text-gray-400" />
        <h3 className="text-xl font-semibold text-gray-700 mb-2">No Analysis Yet</h3>
        <p className="text-gray-500">Upload and analyze a PCAP file to see results</p>
      </div>
    );
  }

  const protocolChartData = protocols
    ? Object.entries(protocols).map(([name, count]) => ({
        name,
        value: count as number,
      }))
    : [];

  const severityCounts = anomalies
    ? anomalies.reduce((acc: any, anomaly: any) => {
        acc[anomaly.severity] = (acc[anomaly.severity] || 0) + 1;
        return acc;
      }, {})
    : {};

  return (
    <div className="space-y-6">
      {/* Summary Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white rounded-lg shadow-md p-6">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-gray-500 text-sm font-medium">Total Packets</p>
              <p className="text-3xl font-bold text-gray-800 mt-2">
                {summary.total_packets.toLocaleString()}
              </p>
            </div>
            <Package className="w-12 h-12 text-blue-500" />
          </div>
        </div>

        <div className="bg-white rounded-lg shadow-md p-6">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-gray-500 text-sm font-medium">Protocols Detected</p>
              <p className="text-3xl font-bold text-gray-800 mt-2">
                {summary.protocols_detected}
              </p>
            </div>
            <Network className="w-12 h-12 text-green-500" />
          </div>
        </div>

        <div className="bg-white rounded-lg shadow-md p-6">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-gray-500 text-sm font-medium">Anomalies Found</p>
              <p className="text-3xl font-bold text-gray-800 mt-2">
                {summary.anomalies_found}
              </p>
            </div>
            <AlertTriangle className="w-12 h-12 text-orange-500" />
          </div>
        </div>

        <div className="bg-white rounded-lg shadow-md p-6">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-gray-500 text-sm font-medium">Critical Issues</p>
              <p className="text-3xl font-bold text-red-600 mt-2">
                {summary.critical_issues}
              </p>
            </div>
            <AlertTriangle className="w-12 h-12 text-red-500" />
          </div>
        </div>
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Protocol Distribution */}
        {protocolChartData.length > 0 && (
          <div className="bg-white rounded-lg shadow-md p-6">
            <h3 className="text-lg font-semibold text-gray-800 mb-4">Protocol Distribution</h3>
            <ResponsiveContainer width="100%" height={300}>
              <PieChart>
                <Pie
                  data={protocolChartData}
                  cx="50%"
                  cy="50%"
                  labelLine={false}
                  label={({ name, percent }) => `${name}: ${percent ? (percent * 100).toFixed(0) : 0}%`}
                  outerRadius={80}
                  fill="#8884d8"
                  dataKey="value"
                >
                  {protocolChartData.map((_, index) => (
                    <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip />
                <Legend />
              </PieChart>
            </ResponsiveContainer>
          </div>
        )}

        {/* Anomaly Severity */}
        {Object.keys(severityCounts).length > 0 && (
          <div className="bg-white rounded-lg shadow-md p-6">
            <h3 className="text-lg font-semibold text-gray-800 mb-4">Anomaly Severity</h3>
            <div className="space-y-4">
              {Object.entries(severityCounts).map(([severity, count]) => {
                const severityColors: Record<string, string> = {
                  CRITICAL: 'bg-red-500',
                  HIGH: 'bg-orange-500',
                  MEDIUM: 'bg-blue-500',
                  LOW: 'bg-green-500',
                };
                
                return (
                  <div key={severity}>
                    <div className="flex justify-between mb-1">
                      <span className="text-sm font-medium text-gray-700">{severity}</span>
                      <span className="text-sm font-medium text-gray-700">{count as number}</span>
                    </div>
                    <div className="w-full bg-gray-200 rounded-full h-2.5">
                      <div
                        className={`h-2.5 rounded-full ${severityColors[severity] || 'bg-gray-500'}`}
                        style={{
                          width: `${((count as number) / summary.anomalies_found) * 100}%`,
                        }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
