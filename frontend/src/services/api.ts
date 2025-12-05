// API Service for WireSense AI
import axios from 'axios';

const API_BASE_URL = 'http://localhost:5000/api';

const api = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    'Content-Type': 'application/json',
  },
});

export interface AnalysisRequest {
  filename: string;
  enable_ai?: boolean;
  max_packets?: number | null;
  groq_api_key?: string;
}

export interface AnalysisSummary {
  total_packets: number;
  protocols_detected: number;
  anomalies_found: number;
  critical_issues: number;
}

export interface AnalysisResponse {
  success: boolean;
  message: string;
  summary: AnalysisSummary;
  reports: {
    html: string;
    json: string;
  };
}

export interface ChatRequest {
  question: string;
}

export interface ChatResponse {
  success: boolean;
  question: string;
  answer: string;
}

export const apiService = {
  // Health check
  healthCheck: async () => {
    const response = await api.get('/health');
    return response.data;
  },

  // Upload PCAP file
  uploadPcap: async (file: File) => {
    const formData = new FormData();
    formData.append('file', file);
    
    const response = await api.post('/upload', formData, {
      headers: {
        'Content-Type': 'multipart/form-data',
      },
    });
    return response.data;
  },

  // Start analysis
  startAnalysis: async (request: AnalysisRequest): Promise<AnalysisResponse> => {
    const response = await api.post('/analyze', request);
    return response.data;
  },

  // Get results
  getResults: async () => {
    const response = await api.get('/results');
    return response.data;
  },

  // Get summary
  getSummary: async () => {
    const response = await api.get('/results/summary');
    return response.data;
  },

  // Get anomalies
  getAnomalies: async (severity?: string) => {
    const response = await api.get('/results/anomalies', {
      params: severity ? { severity } : {},
    });
    return response.data;
  },

  // Get protocols
  getProtocols: async () => {
    const response = await api.get('/results/protocols');
    return response.data;
  },

  // Chat with AI
  chat: async (request: ChatRequest): Promise<ChatResponse> => {
    const response = await api.post('/chat', request);
    return response.data;
  },

  // Download HTML report
  downloadHtmlReport: () => {
    window.open(`${API_BASE_URL}/report/html`, '_blank');
  },

  // Download JSON report
  downloadJsonReport: () => {
    window.open(`${API_BASE_URL}/report/json`, '_blank');
  },
};

export default apiService;
