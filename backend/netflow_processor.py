import pandas as pd
from supabase import create_client, Client

SUPABASE_URL = "https://oymxdrzflqemladanpvv.supabase.co"
SUPABASE_KEY = "sb_publishable_kf0yTrKVgAV-XrdzFbJgUw_kTJwA17c"
supabase: Client = create_client(SUPABASE_URL, SUPABASE_KEY)

def process_netflow(csv_file_path, master_inventory_ips):
    print("Loading NetFlow data...")
    df = pd.read_csv(csv_file_path)
    
    #Identify the Gateway (The most commonly used next_hop IP)
    gateway_ip = df['next_hop'].mode()[0]
    print(f"Detected Network Gateway: {gateway_ip}")

    #Clear old reports from the database so we have a fresh 4-hour window
    supabase.table('compliance_reports').delete().neq('id', 0).execute()

    #Analyze each known Asset IP
    for ip in master_inventory_ips:
        # Filter the data for just this specific IP
        ip_traffic = df[df['src_ip'] == ip]
        
        #Check if the IP is completely missing from the network traffic
        if ip_traffic.empty:
            report_entry = {
                "internal_ip": ip,
                "public_ips_connected": [],
                "protocols_used": [],
                "ports_used": [],
                "passed_gateway": False,
                "suspected_nat": False,
                "is_active": False #flags it as missing
            }
        else:
            #Did any of this IP's traffic bypass the Gateway?
            bypassed_gateway = any(ip_traffic['next_hop'] != gateway_ip)
            
            report_entry = {
                "internal_ip": ip,
                "public_ips_connected": ip_traffic['dest_ip'].unique().tolist(),
                "protocols_used": ip_traffic['protocol'].unique().tolist(),
                "ports_used": ip_traffic['dest_port'].unique().tolist(),
                "passed_gateway": not bypassed_gateway,
                "suspected_nat": bypassed_gateway,#Flags as True if it used a weird next hop
                "is_active": True
            }
            
        print(f"Uploading report for {ip}...")
        supabase.table('compliance_reports').insert(report_entry).execute()

    print("4-Hour Compliance Batch Complete!")

if __name__ == "__main__":
    my_company_ips = ["10.0.1.15", "10.0.1.22", "10.0.1.50", "10.0.1.99"]
    
    process_netflow("backend/sample_netflow.csv", my_company_ips)