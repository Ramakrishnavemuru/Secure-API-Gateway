export type User={id:number;username:string;roles:string[]}
export type Status={mode:string;lab_enabled:boolean;quota:string;api_version:string;capabilities?:{pdf_reports:boolean;burp_import_export:boolean;burp_desktop_presence:string;database:string;access_token_minutes:number;refresh_token_days:number;lab_request_budget:number;lab_bind:string}}
export type Scenario={id:number;key:string;title:string;description:string}
export type History={id:number;method:string;path:string;status_code:number;occurred_at:string}
export type ApiResult<T>={data:T|null;error:{code:string;message:string}|null}
