import {useState} from 'react'
import type {User} from '../types'
import {api,auth} from '../services/api'

export function Login({onDone}:{onDone:(user:User)=>void}){
 const [username,setUsername]=useState(''),[password,setPassword]=useState(''),[error,setError]=useState(''),[busy,setBusy]=useState(false)
 const submit=async(e:React.FormEvent)=>{e.preventDefault();setBusy(true);setError('');try{const data=await api<{access_token:string;refresh_token:string;user:User}>('/api/v1/auth/login',{method:'POST',body:JSON.stringify({username,password})});auth.save(data);onDone(data.user)}catch(e){setError((e as Error).message)}finally{setBusy(false)}}
 return <form onSubmit={submit} className="space-y-4"><label className="block text-sm font-medium">Username<input className="field mt-1" value={username} onChange={e=>setUsername(e.target.value)} required/></label><label className="block text-sm font-medium">Password<input className="field mt-1" type="password" value={password} onChange={e=>setPassword(e.target.value)} required/></label>{error&&<p className="text-sm text-red-600">{error}</p>}<button className="btn w-full" disabled={busy}>{busy?'Signing in…':'Sign in'}</button><p className="text-xs text-muted">For fixture credentials, see the local README.</p></form>
}

export function Register({onDone}:{onDone:()=>void}){
 const [username,setUsername]=useState(''),[email,setEmail]=useState(''),[password,setPassword]=useState(''),[message,setMessage]=useState(''),[busy,setBusy]=useState(false)
 const submit=async(e:React.FormEvent)=>{e.preventDefault();setBusy(true);setMessage('');try{await api('/api/v1/auth/register',{method:'POST',body:JSON.stringify({username,email,password})});setMessage('Account created. Sign in now.');onDone()}catch(e){setMessage((e as Error).message)}finally{setBusy(false)}}
 return <form onSubmit={submit} className="space-y-4"><label className="block text-sm font-medium">Username<input className="field mt-1" minLength={3} value={username} onChange={e=>setUsername(e.target.value)} required/></label><label className="block text-sm font-medium">Email<input className="field mt-1" type="email" value={email} onChange={e=>setEmail(e.target.value)} required/></label><label className="block text-sm font-medium">Password<input className="field mt-1" type="password" minLength={10} value={password} onChange={e=>setPassword(e.target.value)} required/></label>{message&&<p className="text-sm">{message}</p>}<button className="btn w-full" disabled={busy}>Register</button></form>
}
