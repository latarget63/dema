import {createClient} from "npm:@supabase/supabase-js@2.49.4";
const origin="https://latarget63.github.io";
Deno.serve(async req=>{
 const headers={"Access-Control-Allow-Origin":origin,"Access-Control-Allow-Headers":"authorization, apikey, content-type, x-client-info","Access-Control-Allow-Methods":"POST, OPTIONS","Cache-Control":"no-store","Content-Type":"application/json","Vary":"Origin"};
 const reply=(status:number,data:unknown)=>new Response(JSON.stringify(data),{status,headers});
 if(req.headers.get("origin")&&req.headers.get("origin")!==origin)return reply(403,{error:"Forbidden"});
 if(req.method==="OPTIONS")return new Response(null,{status:204,headers});
 if(req.method!=="POST")return reply(405,{error:"Method not allowed"});
 const token=req.headers.get("authorization")?.match(/^Bearer (\S+)$/i)?.[1];
 if(!token)return reply(401,{error:"Unauthorized"});
 try{
 const sb=createClient(Deno.env.get("SUPABASE_URL")!,Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,{auth:{persistSession:false,autoRefreshToken:false}});
 const {data:{user},error}=await sb.auth.getUser(token);
 if(error||!user||!user.email_confirmed_at)return reply(401,{error:"Unauthorized"});
 const role=await sb.from("dema_admins").select("user_id").eq("user_id",user.id).maybeSingle();
 if(role.error||!role.data)return reply(403,{error:"Forbidden"});
 const users=[];let complete=false;
 for(let page=1;page<=20;page++){const r=await sb.auth.admin.listUsers({page,perPage:500});if(r.error)throw r.error;users.push(...r.data.users.map(u=>({id:u.id,email:u.email||"",first_name:typeof u.user_metadata?.first_name==="string"?u.user_metadata.first_name.slice(0,60):"",created_at:u.created_at,confirmed:!!u.email_confirmed_at,last_sign_in_at:u.last_sign_in_at||null,banned:!!u.banned_until&&Date.parse(u.banned_until)>Date.now()})));if(r.data.users.length<500){complete=true;break}}
 return reply(200,{users,complete});
 }catch{return reply(500,{error:"Service unavailable"})}
});