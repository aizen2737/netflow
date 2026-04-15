import { useEffect, useState } from 'react';
import { supabase } from './supabase';
import ForceGraph2D from 'react-force-graph-2d';
import Papa from 'papaparse'; 

function App() {
  const [reports, setReports] = useState([]);
  const [graphData, setGraphData] = useState({ nodes: [], links: [] });
  const [isProcessing, setIsProcessing] = useState(false);

  const myCompanyIps = ["10.0.1.15", "10.0.1.22", "10.0.1.50", "10.0.1.99"];

  useEffect(() => {
    fetchReports();
  }, []);

  async function fetchReports() {
    const { data, error } = await supabase.from('compliance_reports').select('*');
    if (!error) {
      setReports(data);
      buildGraph(data);
    }
  }

  const handleFileUpload = (event) => {
    const file = event.target.files[0];
    if (!file) return;
    setIsProcessing(true);

    Papa.parse(file, {
      header: true,
      skipEmptyLines: true,
      complete: async function (results) {
        const trafficData = results.data;
        
        const nextHops = trafficData.map(row => row.next_hop).filter(Boolean);
        const gatewayIp = nextHops.sort((a,b) =>
          nextHops.filter(v => v===a).length - nextHops.filter(v => v===b).length
        ).pop();

        await supabase.from('compliance_reports').delete().neq('id', 0);

        const newReports = myCompanyIps.map(ip => {
          const ipTraffic = trafficData.filter(row => row.src_ip === ip);
          
          if (ipTraffic.length === 0) {
            return { internal_ip: ip, public_ips_connected: [], protocols_used: [], ports_used: [], passed_gateway: false, suspected_nat: false, is_active: false };
          }

          const bypassedGateway = ipTraffic.some(row => row.next_hop !== gatewayIp);
          
          return {
            internal_ip: ip,
            public_ips_connected: [...new Set(ipTraffic.map(r => r.dest_ip))],
            protocols_used: [...new Set(ipTraffic.map(r => r.protocol))],
            ports_used: [...new Set(ipTraffic.map(r => parseInt(r.dest_port)))],
            passed_gateway: !bypassedGateway,
            suspected_nat: bypassedGateway,
            is_active: true
          };
        });

        await supabase.from('compliance_reports').insert(newReports);
        fetchReports();
        setIsProcessing(false);
      }
    });
  };

  function buildGraph(data) {
    let nodes = [{ id: 'Gateway', group: 1, val: 5 }]; // Made Gateway node slightly larger
    let links = [];
    let addedNodes = new Set(['Gateway']);

    data.forEach(report => {
      if (!addedNodes.has(report.internal_ip)) {
        nodes.push({ id: report.internal_ip, group: report.is_active ? 2 : 4, val: 3 }); 
        addedNodes.add(report.internal_ip);
        if (report.is_active) links.push({ source: 'Gateway', target: report.internal_ip });
      }

      report.public_ips_connected.forEach(pubIp => {
         if (!addedNodes.has(pubIp)) {
            nodes.push({ id: pubIp, group: 3, val: 1 }); // Public IPs are smaller
            addedNodes.add(pubIp);
         }
         links.push({ source: report.internal_ip, target: pubIp });
      });
    });

    setGraphData({ nodes, links });
  }

  // --- UI HELPER COMPONENTS ---
  // A reusable component to draw our nice status badges
  const StatusBadge = ({ report }) => {
    if (!report.is_active) return <span style={{ backgroundColor: '#334155', color: '#94a3b8', padding: '4px 10px', borderRadius: '20px', fontSize: '0.85rem', fontWeight: 'bold' }}>Offline</span>;
    if (report.passed_gateway) return <span style={{ backgroundColor: '#064e3b', color: '#34d399', padding: '4px 10px', borderRadius: '20px', fontSize: '0.85rem', fontWeight: 'bold' }}>Gateway Secure</span>;
    return <span style={{ backgroundColor: '#7f1d1d', color: '#f87171', padding: '4px 10px', borderRadius: '20px', fontSize: '0.85rem', fontWeight: 'bold' }}>Rogue NAT</span>;
  };

  return (
    // Main App Background (Deep Slate)
    <div style={{ padding: '40px', fontFamily: '"Inter", "Segoe UI", sans-serif', backgroundColor: '#0f172a', color: '#f8fafc', minHeight: '100vh', boxSizing: 'border-box' }}>
      
      {/* HEADER SECTION */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '30px' }}>
        <div>
            <h1 style={{ margin: 0, fontSize: '2rem', background: 'linear-gradient(to right, #38bdf8, #818cf8)', WebkitBackgroundClip: 'text', WebkitTextFillColor: 'transparent' }}>
                NetFlow Analyzer
            </h1>
            <p style={{ margin: '5px 0 0 0', color: '#94a3b8' }}>Real-time 4-hour rolling compliance dashboard</p>
        </div>
        
        {/* Upload Button */}
        <div>
            <label style={{ cursor: 'pointer', backgroundColor: '#2563eb', color: 'white', padding: '12px 24px', borderRadius: '8px', fontWeight: 'bold', boxShadow: '0 4px 6px -1px rgba(0, 0, 0, 0.3)', transition: 'all 0.2s' }}>
                {isProcessing ? "Analyzing Traffic..." : "⇪ Upload NetFlow CSV"}
                <input type="file" accept=".csv" onChange={handleFileUpload} style={{ display: 'none' }} />
            </label>
        </div>
      </div>

      {/* DASHBOARD WIDGETS */}
      <div style={{ display: 'flex', gap: '25px', flexWrap: 'wrap' }}>
        
        {/* LEFT: Graph Widget */}
        <div style={{ flex: '1 1 500px', backgroundColor: '#1e293b', border: '1px solid #334155', borderRadius: '12px', overflow: 'hidden', boxShadow: '0 10px 15px -3px rgba(0, 0, 0, 0.4)' }}>
          <div style={{ padding: '15px 20px', borderBottom: '1px solid #334155', backgroundColor: '#0f172a' }}>
              <h3 style={{ margin: 0, color: '#e2e8f0', fontSize: '1.1rem' }}>Network Topology Map</h3>
          </div>
          <div style={{ backgroundColor: '#020617' }}> {/* Very dark background for graph clarity */}
            <ForceGraph2D 
                graphData={graphData} 
                width={700} 
                height={500} 
                nodeAutoColorBy="group" 
                nodeLabel="id"
                linkColor={() => '#334155'} // Subdued link colors
            />
          </div>
        </div>

        {/* RIGHT: Table Widget */}
        <div style={{ flex: '1 1 500px', backgroundColor: '#1e293b', border: '1px solid #334155', borderRadius: '12px', boxShadow: '0 10px 15px -3px rgba(0, 0, 0, 0.4)', overflow: 'hidden' }}>
          <div style={{ padding: '15px 20px', borderBottom: '1px solid #334155', backgroundColor: '#0f172a' }}>
              <h3 style={{ margin: 0, color: '#e2e8f0', fontSize: '1.1rem' }}>Asset Compliance Report</h3>
          </div>
          
          <div style={{ padding: '20px' }}>
            <table style={{ width: '100%', textAlign: 'left', borderCollapse: 'collapse' }}>
                <thead>
                <tr>
                    <th style={{ padding: '12px', borderBottom: '2px solid #334155', color: '#94a3b8', textTransform: 'uppercase', fontSize: '0.8rem', letterSpacing: '1px' }}>Asset IP</th>
                    <th style={{ padding: '12px', borderBottom: '2px solid #334155', color: '#94a3b8', textTransform: 'uppercase', fontSize: '0.8rem', letterSpacing: '1px' }}>Active Ports</th>
                    <th style={{ padding: '12px', borderBottom: '2px solid #334155', color: '#94a3b8', textTransform: 'uppercase', fontSize: '0.8rem', letterSpacing: '1px' }}>Network Status</th>
                </tr>
                </thead>
                <tbody>
                {reports.map((r) => (
                    <tr key={r.id} style={{ borderBottom: '1px solid #334155', transition: 'background-color 0.2s' }}>
                        <td style={{ padding: '16px 12px', fontWeight: 'bold', color: '#38bdf8' }}>{r.internal_ip}</td>
                        <td style={{ padding: '16px 12px', color: '#cbd5e1' }}>
                            {r.ports_used.length > 0 ? r.ports_used.join(', ') : '-'}
                        </td>
                        <td style={{ padding: '16px 12px' }}>
                            <StatusBadge report={r} />
                        </td>
                    </tr>
                ))}
                </tbody>
            </table>
          </div>
        </div>

      </div>
    </div>
  );
}

export default App;