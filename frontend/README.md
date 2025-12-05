# WireSense AI - Frontend

Professional React-based web interface for the WireSense AI network traffic analyzer.

## Features

### 📤 File Upload
- Drag-and-drop PCAP file upload
- Support for .pcap and .pcapng formats
- Real-time upload status and validation
- File size display

### 📊 Dashboard
- Real-time analysis statistics
- Protocol distribution pie chart
- Anomaly severity breakdown
- Key metrics cards (packets, protocols, anomalies, critical issues)

### 🚨 Anomaly Viewer
- Color-coded severity levels (Critical, High, Medium, Low)
- Expandable anomaly details
- Filter by severity
- Detailed packet information (source, destination, protocol, timestamp)

### 🤖 AI Chat
- Natural language interface for querying analysis results
- Powered by Groq (Llama 3.3 70B)
- Context-aware responses
- Real-time chat interface

### 📥 Report Downloads
- Export HTML reports (human-readable)
- Export JSON reports (machine-readable)
- One-click download functionality

## Tech Stack

- **React 19.2** - Modern React with hooks
- **TypeScript** - Type-safe development
- **Vite 7.2** - Lightning-fast build tool
- **TailwindCSS 4.1** - Utility-first styling
- **Recharts** - Data visualization
- **Lucide React** - Beautiful icons
- **Axios** - HTTP client

## Getting Started

### Prerequisites

- Node.js 18+ (or Bun)
- Backend API running at `http://localhost:5000`

### Installation

```bash
# Install dependencies
npm install

# Or with Bun
bun install
```

### Development

```bash
# Start development server
npm run dev

# Or with Bun
bun dev
```

The app will be available at `http://localhost:5173`

### Build for Production

```bash
# Build optimized production bundle
npm run build

# Preview production build
npm run preview
```

## Usage

1. **Upload PCAP File**
   - Click "Home" tab
   - Select a PCAP file (captured with Wireshark, tcpdump, etc.)
   - Click "Upload File"

2. **Configure Analysis**
   - Enable AI analysis (optional, requires Groq API key)
   - Set max packets limit (optional)
   - Enter Groq API key if using AI (get free key at console.groq.com)
   - Click "Start Analysis"

3. **View Results**
   - **Dashboard**: Overview of analysis with charts
   - **Anomalies**: Detailed list of detected security issues
   - **AI Chat**: Ask questions about your traffic
   - **Reports**: Download detailed reports

## API Configuration

The frontend connects to the backend API at `http://localhost:5000/api`.

To change the API URL, edit `src/services/api.ts`:

```typescript
const API_BASE_URL = 'http://your-backend-url/api';
```

## Component Architecture

```
src/
├── App.tsx                    # Main application with routing
├── main.tsx                   # Application entry point
├── services/
│   └── api.ts                # API service layer
└── components/
    ├── FileUpload.tsx        # PCAP file upload
    ├── AnalysisPanel.tsx     # Analysis configuration
    ├── Dashboard.tsx         # Statistics and charts
    ├── AnomalyViewer.tsx     # Anomaly list with filters
    ├── AIChat.tsx            # AI chat interface
    └── ReportDownload.tsx    # Report export buttons
```

## Color Coding

### Severity Levels
- 🔴 **Critical**: Red (immediate attention required)
- 🟠 **High**: Orange (serious security concern)
- 🔵 **Medium**: Blue (moderate issue)
- 🟢 **Low**: Green (minor informational)

## Browser Support

- Chrome 90+
- Firefox 88+
- Safari 14+
- Edge 90+

## Development Tips

### Hot Module Replacement
Vite provides instant HMR - changes appear immediately without full page reload.

### Type Safety
TypeScript ensures compile-time safety. Run type checking:
```bash
npm run build  # TypeScript compiles during build
```

### Linting
```bash
npm run lint
```

## Troubleshooting

### Backend Connection Issues
- Ensure backend is running: `uv run wiresense serve`
- Check backend is accessible at `http://localhost:5000/api/health`
- Verify CORS is enabled on backend

### AI Chat Not Working
- Make sure analysis was run with AI enabled
- Verify Groq API key is valid
- Check backend has `GROQ_API_KEY` configured

### Upload Fails
- Check file is valid PCAP/PCAPNG format
- Ensure file size is reasonable (<500MB recommended)
- Verify backend has write permissions in uploads directory

## License

MIT License - See backend LICENSE file for details