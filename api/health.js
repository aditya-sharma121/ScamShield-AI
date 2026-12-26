import { neon } from "@neondatabase/serverless";
export default async function handler(req,res){
 if(req.method!=="GET")return res.status(405).json({detail:"Method not allowed"});
 try{const sql=neon(process.env.DATABASE_URL);await sql`SELECT 1`;return res.status(200).json({status:"ok",database:"connected"})}
 catch(error){console.error("health_database_error",error?.message);return res.status(503).json({status:"error",database:"unavailable"})}
}