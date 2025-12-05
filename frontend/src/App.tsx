import { useState } from 'react';
import { Activity, Home, BarChart3, AlertTriangle, MessageSquare, FileDown } from 'lucide-react';
import { Tabs, TabsContent, TabsList, TabsTrigger } from './components/ui/tabs';
import FileUpload from './components/FileUpload';
import AnalysisPanel from './components/AnalysisPanel';
import Dashboard from './components/Dashboard';
import AnomalyViewer from './components/AnomalyViewer';
import AIChat from './components/AIChat';
import ReportDownload from './components/ReportDownload';
import type { AnalysisResponse, AnalysisSummary } from './services/api';

function App() {
  const [uploadedFile, setUploadedFile] = useState<string | null>(null);
  const [analysisSummary, setAnalysisSummary] = useState<AnalysisSummary | null>(null);
  const [hasAnalysis, setHasAnalysis] = useState(false);

  const handleUploadComplete = (filename: string) => {
    setUploadedFile(filename);
  };

  const handleAnalysisComplete = (results: AnalysisResponse) => {
    setAnalysisSummary(results.summary);
    setHasAnalysis(true);
  };

  return (
    <div className="min-h-screen bg-background">
      {/* Header */}
      <header className="border-b bg-card">
        <div className="container mx-auto px-4 sm:px-6 lg:px-8 py-6">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-lg bg-primary flex items-center justify-center">
              <Activity className="w-6 h-6 text-primary-foreground" />
            </div>
            <div>
              <h1 className="text-2xl font-bold">WireSense AI</h1>
              <p className="text-sm text-muted-foreground">AI-Powered Network Traffic Analyzer</p>
            </div>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="container mx-auto px-4 sm:px-6 lg:px-8 py-8">
        <Tabs defaultValue="home" className="w-full">
          <TabsList className="grid w-full grid-cols-5 lg:w-auto lg:inline-grid">
            <TabsTrigger value="home" className="gap-2">
              <Home className="w-4 h-4" />
              <span className="hidden sm:inline">Home</span>
            </TabsTrigger>
            <TabsTrigger value="dashboard" disabled={!hasAnalysis} className="gap-2">
              <BarChart3 className="w-4 h-4" />
              <span className="hidden sm:inline">Dashboard</span>
            </TabsTrigger>
            <TabsTrigger value="anomalies" disabled={!hasAnalysis} className="gap-2">
              <AlertTriangle className="w-4 h-4" />
              <span className="hidden sm:inline">Anomalies</span>
            </TabsTrigger>
            <TabsTrigger value="chat" disabled={!hasAnalysis} className="gap-2">
              <MessageSquare className="w-4 h-4" />
              <span className="hidden sm:inline">AI Chat</span>
            </TabsTrigger>
            <TabsTrigger value="reports" disabled={!hasAnalysis} className="gap-2">
              <FileDown className="w-4 h-4" />
              <span className="hidden sm:inline">Reports</span>
            </TabsTrigger>
          </TabsList>

          <div className="mt-8">
            <TabsContent value="home" className="space-y-8">
              <FileUpload onUploadComplete={handleUploadComplete} />
              {uploadedFile && (
                <AnalysisPanel
                  filename={uploadedFile}
                  onAnalysisComplete={handleAnalysisComplete}
                />
              )}
            </TabsContent>

            <TabsContent value="dashboard">
              <Dashboard summary={analysisSummary} />
            </TabsContent>

            <TabsContent value="anomalies">
              <AnomalyViewer />
            </TabsContent>

            <TabsContent value="chat">
              <AIChat />
            </TabsContent>

            <TabsContent value="reports">
              <ReportDownload />
            </TabsContent>
          </div>
        </Tabs>
      </main>

      {/* Footer */}
      <footer className="border-t mt-12 bg-card">
        <div className="container mx-auto px-4 sm:px-6 lg:px-8 py-6">
          <p className="text-center text-sm text-muted-foreground">
            WireSense AI - Network Traffic Analysis with Artificial Intelligence
          </p>
        </div>
      </footer>
    </div>
  );
}

export default App;

