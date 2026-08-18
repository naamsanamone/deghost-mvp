from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from database import get_db
from models import User, Org
from schemas import SignupRequest, LoginRequest, TokenResponse, APIKeyResponse
from auth import hash_password, verify_password, create_access_token, generate_api_key, get_current_user

router = APIRouter()

@router.post("/signup", response_model=TokenResponse)
async def signup(request: SignupRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(User).where(User.email == request.email))
    if result.scalar_one_or_none():
        raise HTTPException(status_code=400, detail="Email already registered")
    
    new_org = Org(name=request.org_name)
    db.add(new_org)
    await db.commit()
    await db.refresh(new_org)
    
    new_user = User(
        email=request.email,
        password_hash=hash_password(request.password),
        name=request.name,
        org_id=new_org.id
    )
    db.add(new_user)
    await db.commit()
    await db.refresh(new_user)
    
    access_token = create_access_token(data={"sub": new_user.email})
    return TokenResponse(access_token=access_token, token_type="bearer")

@router.post("/login", response_model=TokenResponse)
async def login(request: LoginRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(User).where(User.email == request.email))
    user = result.scalar_one_or_none()
    
    if not user or not verify_password(request.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    
    access_token = create_access_token(data={"sub": user.email})
    return TokenResponse(access_token=access_token, token_type="bearer")

@router.post("/api-key", response_model=APIKeyResponse)
async def create_api_key(current_user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    api_key = generate_api_key()
    
    result = await db.execute(select(Org).where(Org.id == current_user.org_id))
    org = result.scalar_one_or_none()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")
        
    org.api_key_hash = hash_password(api_key)
    await db.commit()
    
    return APIKeyResponse(api_key=api_key)
