import { useState } from 'react';
import { Upload, FileCheck, AlertCircle } from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from './ui/card';
import { Button } from './ui/button';
import { Alert, AlertDescription } from './ui/alert';
import apiService from '../services/api';

interface FileUploadProps {
  onUploadComplete: (filename: string) => void;
}

export default function FileUpload({ onUploadComplete }: FileUploadProps) {
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState(false);

  const handleFileSelect = (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (file) {
      if (file.name.endsWith('.pcap') || file.name.endsWith('.pcapng') || file.name.endsWith('.cap')) {
        setSelectedFile(file);
        setError(null);
        setSuccess(false);
      } else {
        setError('Please select a valid PCAP file (.pcap, .pcapng, or .cap)');
        setSelectedFile(null);
      }
    }
  };

  const handleUpload = async () => {
    if (!selectedFile) return;

    setUploading(true);
    setError(null);

    try {
      const response = await apiService.uploadPcap(selectedFile);
      if (response.success) {
        setSuccess(true);
        onUploadComplete(response.filename);
      } else {
        setError(response.message || 'Upload failed');
      }
    } catch (err) {
      setError('Failed to upload file. Make sure the backend is running.');
    } finally {
      setUploading(false);
    }
  };

  return (
    <Card className="w-full max-w-2xl mx-auto">
      <CardHeader className="text-center space-y-2">
        <div className="mx-auto w-12 h-12 rounded-full bg-primary/10 flex items-center justify-center mb-2">
          <Upload className="w-6 h-6 text-primary" />
        </div>
        <CardTitle className="text-2xl">Upload Network Capture</CardTitle>
        <CardDescription>
          Select a PCAP file to analyze network traffic
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="border-2 border-dashed rounded-lg p-8 text-center hover:border-primary/50 transition-colors cursor-pointer bg-muted/50">
          <input
            type="file"
            accept=".pcap,.pcapng,.cap"
            onChange={handleFileSelect}
            className="hidden"
            id="file-upload"
          />
          <label
            htmlFor="file-upload"
            className="cursor-pointer flex flex-col items-center"
          >
            {selectedFile ? (
              <>
                <FileCheck className="w-12 h-12 text-green-500 mb-3" />
                <span className="font-medium text-lg">{selectedFile.name}</span>
                <span className="text-muted-foreground text-sm mt-1">
                  {(selectedFile.size / 1024 / 1024).toFixed(2)} MB
                </span>
              </>
            ) : (
              <>
                <Upload className="w-12 h-12 text-muted-foreground mb-3" />
                <span className="font-medium">Click to select a file</span>
                <span className="text-muted-foreground text-sm mt-1">PCAP or PCAPNG format</span>
              </>
            )}
          </label>
        </div>

        {error && (
          <Alert variant="destructive">
            <AlertCircle className="h-4 w-4" />
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}

        {success && (
          <Alert className="border-green-200 bg-green-50 text-green-900">
            <FileCheck className="h-4 w-4" />
            <AlertDescription>File uploaded successfully!</AlertDescription>
          </Alert>
        )}

        <Button
          onClick={handleUpload}
          disabled={!selectedFile || uploading}
          className="w-full"
          size="lg"
        >
          {uploading ? (
            <>
              <div className="animate-spin rounded-full h-4 w-4 border-b-2 border-white mr-2" />
              Uploading...
            </>
          ) : (
            <>
              <Upload className="w-4 h-4 mr-2" />
              Upload File
            </>
          )}
        </Button>
      </CardContent>
    </Card>
  );
}
