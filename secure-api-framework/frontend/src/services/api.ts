import type {ApiResult,User} from '../types'

const accessKey='saf_access',refreshKey='saf_refresh',userKey='saf_user'
export const auth={
  user:():User|null=>{try{return JSON.parse(sessionStorage.getItem(userKey)||'null')}catch{return null}},
  save:(data:{access_token:string;refresh_token:string;user:User})=>{sessionStorage.setItem(accessKey,data.access_token);sessionStorage.setItem(refreshKey,data.refresh_token);sessionStorage.setItem(userKey,JSON.stringify(data.user))},
  clear:()=>{sessionStorage.removeItem(accessKey);sessionStorage.removeItem(refreshKey);sessionStorage.removeItem(userKey)},
  token:()=>sessionStorage.getItem(accessKey)
}

export async function api<T>(path:string,options:RequestInit={},retry=true):Promise<T>{
  const token=sessionStorage.getItem(accessKey)
  const headers=new Headers(options.headers)
  if(options.body)headers.set('Content-Type','application/json')
  if(token)headers.set('Authorization',`Bearer ${token}`)
  const response=await fetch(path,{...options,headers})
  const payload=await response.json() as ApiResult<T>
  if(response.status===401 && retry && sessionStorage.getItem(refreshKey) && path!=='/api/v1/auth/refresh'){
    try{
      const refresh=await fetch('/api/v1/auth/refresh',{method:'POST',headers:{Authorization:`Bearer ${sessionStorage.getItem(refreshKey)}`}})
      const refreshed=await refresh.json() as ApiResult<{access_token:string}>
      if(refresh.ok && refreshed.data){sessionStorage.setItem(accessKey,refreshed.data.access_token);return api<T>(path,options,false)}
    }catch{ /* return original API error */ }
    auth.clear();window.dispatchEvent(new Event('auth-expired'))
  }
  if(!response.ok)throw new Error(payload.error?.message||`HTTP ${response.status}`)
  return payload.data as T
}

export async function download(path:string):Promise<{blob:Blob;filename:string}>{
  const token=auth.token()
  const response=await fetch(path,{headers:token?{Authorization:`Bearer ${token}`}:{}})
  if(!response.ok){let message=`HTTP ${response.status}`;try{message=(await response.json()).error?.message||message}catch{ /* retain status */ }throw new Error(message)}
  const disposition=response.headers.get('Content-Disposition')||''
  const filename=disposition.match(/filename="?([^";]+)"?/)?.[1]||'download'
  return {blob:await response.blob(),filename}
}

export async function upload(path:string,file:File):Promise<unknown>{
  const token=auth.token()
  const form=new FormData();form.append('file',file)
  const response=await fetch(path,{method:'POST',headers:token?{Authorization:`Bearer ${token}`}:{},body:form})
  const body=await response.json()
  if(!response.ok)throw new Error(body.error?.message||`HTTP ${response.status}`)
  return body.data
}

export async function rawRequest(path:string,method:string,body:string):Promise<{status:number;payload:unknown}>{
  const headers:Record<string,string>={}
  if(body)headers['Content-Type']='application/json'
  const token=sessionStorage.getItem(accessKey)
  if(token)headers.Authorization=`Bearer ${token}`
  const response=await fetch(path,{method,headers,body:body||undefined})
  const payload=await response.json()
  return {status:response.status,payload}
}
