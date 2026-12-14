import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from contextlib import asynccontextmanager
import psycopg
from psycopg.rows import dict_row
import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from fastapi import FastAPI, Depends, HTTPException, Request, Response
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.responses import FileResponse, JSONResponse
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

ph = PasswordHasher()
secret = os.environ['JWT_SECRET']
def db():
    return psycopg.connect(host='db', dbname='garage', user='garage', password=os.environ['DB_PASSWORD'], row_factory=dict_row)

@asynccontextmanager
async def lifespan(app):
    with db() as c:
        c.execute('CREATE TABLE IF NOT EXISTS users (id serial PRIMARY KEY, username text UNIQUE NOT NULL, password text NOT NULL, role text NOT NULL)')
        c.execute('CREATE TABLE IF NOT EXISTS vehicles (id serial PRIMARY KEY, owner integer REFERENCES users(id), plate text NOT NULL, model text NOT NULL)')
        c.execute('CREATE TABLE IF NOT EXISTS appointments (id serial PRIMARY KEY, vehicle integer REFERENCES vehicles(id), service text NOT NULL, status text NOT NULL DEFAULT \'Pendiente\')')
        c.execute('INSERT INTO users(username,password,role) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING', ('admin',ph.hash(os.environ['ADMIN_PASSWORD']),'admin'))
    yield
app = FastAPI(title='SecureGarage API', version='0.1.0', lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
static = Path(__file__).parent / 'static'
app.mount('/static', StaticFiles(directory=static), name='static')
@app.get('/', include_in_schema=False)
def home(): return FileResponse(static/'index.html')
@app.get('/health')
def health(): return {'status':'ok'}
class Credentials(BaseModel):
    username: str = Field(min_length=3,max_length=60)
    password: str = Field(min_length=12,max_length=128)
class Vehicle(BaseModel):
    plate: str = Field(min_length=2,max_length=20)
    model: str = Field(min_length=2,max_length=100)
class Appointment(BaseModel):
    vehicle: int
    service: str = Field(min_length=3,max_length=200)
class Status(BaseModel):
    status: str
bearer=HTTPBearer()
def current(auth: HTTPAuthorizationCredentials=Depends(bearer)):
    try:
        uid=int(jwt.decode(auth.credentials,secret,algorithms=['HS256'],options={'require':['exp','sub']})['sub'])
    except (jwt.InvalidTokenError,ValueError): raise HTTPException(401,'Token invalido')
    with db() as c: u=c.execute('SELECT id,username,role FROM users WHERE id=%s',(uid,)).fetchone()
    if not u: raise HTTPException(401,'Usuario inexistente')
    return u
def require_admin(u=Depends(current)):
    if u['role'] != 'admin':
        raise HTTPException(403, 'Acceso denegado')
    return u

@app.post('/api/docs-session', include_in_schema=False)
def docs_session(response: Response, u=Depends(require_admin)):
    ticket = jwt.encode({'sub': str(u['id']), 'exp': datetime.now(timezone.utc)+timedelta(minutes=10), 'aud': 'securegarage-docs'}, secret, algorithm='HS256')
    response.set_cookie('sg_docs', ticket, httponly=True, samesite='strict', secure=os.getenv('COOKIE_SECURE', 'false').lower() == 'true', max_age=600)
    response.headers['Cache-Control'] = 'no-store'
    return {'status': 'ok'}

@app.delete('/api/docs-session', include_in_schema=False)
def close_docs(response: Response):
    response.delete_cookie('sg_docs')
    return {'status': 'ok'}

def docs_admin(request: Request):
    header = request.headers.get('authorization', '')
    if header.lower().startswith('bearer '):
        u = current(HTTPAuthorizationCredentials(scheme='Bearer', credentials=header[7:]))
    else:
        try:
            claims = jwt.decode(request.cookies.get('sg_docs', ''), secret, algorithms=['HS256'], audience='securegarage-docs', options={'require': ['exp', 'sub', 'aud']})
            uid = int(claims['sub'])
        except (jwt.InvalidTokenError, ValueError):
            raise HTTPException(401, 'Autenticacion requerida')
        with db() as c:
            u = c.execute('SELECT id,username,role FROM users WHERE id=%s', (uid,)).fetchone()
    if not u or u['role'] != 'admin':
        raise HTTPException(403, 'Acceso denegado')

@app.get('/docs', include_in_schema=False)
def protected_docs(u=Depends(docs_admin)):
    response = get_swagger_ui_html(openapi_url='/openapi.json', title='SecureGarage API')
    response.headers['Cache-Control'] = 'no-store'
    return response

@app.get('/openapi.json', include_in_schema=False)
def protected_schema(u=Depends(docs_admin)):
    return JSONResponse(app.openapi(), headers={'Cache-Control': 'no-store'})

@app.post('/api/register',status_code=201)
def register(data:Credentials):
    with db() as c:
        u=c.execute('INSERT INTO users(username,password,role) VALUES (%s,%s,\'client\') ON CONFLICT DO NOTHING RETURNING id',(data.username,ph.hash(data.password))).fetchone()
        if not u: raise HTTPException(409,'Usuario existente')
    return u
@app.post('/api/login')
def login(data:Credentials):
    with db() as c: u=c.execute('SELECT * FROM users WHERE username=%s',(data.username,)).fetchone()
    try:
        if not u or not ph.verify(u['password'],data.password): raise HTTPException(401,'Credenciales invalidas')
    except VerificationError: raise HTTPException(401,'Credenciales invalidas')
    return {'access_token':jwt.encode({'sub':str(u['id']),'exp':datetime.now(timezone.utc)+timedelta(minutes=30)},secret,algorithm='HS256'),'role':u['role']}
@app.get('/api/me')
def me(u=Depends(current)): return u
@app.get('/api/vehicles')
def vehicles(u=Depends(current)):
    with db() as c:
        return c.execute('SELECT * FROM vehicles WHERE owner=%s',(u['id'],)).fetchall() if u['role']=='client' else c.execute('SELECT * FROM vehicles').fetchall()
@app.post('/api/vehicles',status_code=201)
def add_vehicle(v:Vehicle,u=Depends(current)):
    with db() as c: return c.execute('INSERT INTO vehicles(owner,plate,model) VALUES (%s,%s,%s) RETURNING id',(u['id'],v.plate,v.model)).fetchone()
@app.get('/api/appointments')
def appointments(u=Depends(current)):
    with db() as c:
        return c.execute('SELECT a.*,v.plate FROM appointments a JOIN vehicles v ON v.id=a.vehicle WHERE v.owner=%s',(u['id'],)).fetchall() if u['role']=='client' else c.execute('SELECT a.*,v.plate FROM appointments a JOIN vehicles v ON v.id=a.vehicle').fetchall()
@app.post('/api/appointments',status_code=201)
def add_appointment(a:Appointment,u=Depends(current)):
    with db() as c:
        v=c.execute('SELECT owner FROM vehicles WHERE id=%s',(a.vehicle,)).fetchone()
        if not v or (u['role']=='client' and v['owner']!=u['id']): raise HTTPException(404,'Vehiculo no encontrado')
        return c.execute('INSERT INTO appointments(vehicle,service) VALUES (%s,%s) RETURNING id',(a.vehicle,a.service)).fetchone()
@app.patch('/api/appointments/{aid}')
def update(aid:int,s:Status,u=Depends(current)):
    if u['role'] not in ('admin','mechanic'): raise HTTPException(403,'Acceso denegado')
    if s.status not in ('Pendiente','En proceso','Completado'): raise HTTPException(422,'Estado invalido')
    with db() as c:
        a=c.execute('UPDATE appointments SET status=%s WHERE id=%s RETURNING id',(s.status,aid)).fetchone()
        if not a: raise HTTPException(404,'Cita inexistente')
    return a

class RoleChange(BaseModel):
    role: str

@app.get('/api/users')
def list_users(u=Depends(current)):
    if u['role'] != 'admin': raise HTTPException(403,'Acceso denegado')
    with db() as c:
        return c.execute('SELECT id,username,role FROM users ORDER BY id').fetchall()

@app.patch('/api/users/{uid}')
def change_role(uid:int,data:RoleChange,u=Depends(current)):
    if u['role'] != 'admin' or uid == u['id']: raise HTTPException(403,'Acceso denegado')
    if data.role not in ('client','mechanic','admin'): raise HTTPException(422,'Rol invalido')
    with db() as c:
        result=c.execute('UPDATE users SET role=%s WHERE id=%s RETURNING id,role',(data.role,uid)).fetchone()
        if not result: raise HTTPException(404,'Usuario inexistente')
    return result
