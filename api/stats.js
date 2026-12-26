import { neon } from "@neondatabase/serverless";
export default async function handler(req,res){
 if(req.method!=="GET")return res.status(405).json({detail:"Method not allowed"});
 if(!process.env.DATABASE_URL)return res.status(503).json({detail:"Database is not configured"});
 try{
  const sql=neon(process.env.DATABASE_URL);
  const rows=await sql`SELECT COUNT(*)::int AS total_scans,COUNT(*) FILTER(WHERE risk_level='high')::int AS high_risk_scans,COUNT(*) FILTER(WHERE risk_level='medium')::int AS medium_risk_scans FROM scan_events`;
  return res.status(200).json({database:"connected",...rows[0]});
 }catch(error){console.error("stats_database_error",error?.message);return res.status(503).json({detail:"Statistics are temporarily unavailable"})}
}