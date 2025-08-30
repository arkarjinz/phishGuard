import { NextRequest, NextResponse } from 'next/server';

export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);
    const limit = searchParams.get('limit') || '10';
    
    const token = request.headers.get('authorization')?.replace('Bearer ', '') || 
                  request.cookies.get('token')?.value;
    
    console.log('Sessions API - Token present:', !!token);
    console.log('Sessions API - Authorization header:', request.headers.get('authorization'));
    
    if (!token) {
      return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
    }

    const pythonUrl = `${process.env.NEXT_PUBLIC_PYTHON_API_URL}/sessions?limit=${limit}`;
    console.log('Sessions API - Calling Python backend:', pythonUrl);

    const response = await fetch(pythonUrl, {
      headers: {
        'Authorization': `Bearer ${token}`,
        'Content-Type': 'application/json',
      },
    });

    console.log('Sessions API - Python response status:', response.status);

    if (!response.ok) {
      const errorText = await response.text();
      console.error('Sessions API - Python error response:', errorText);
      throw new Error(`Failed to fetch sessions: ${response.statusText}`);
    }

    const sessions = await response.json();
    console.log('Sessions API - Success, sessions count:', sessions.length);
    return NextResponse.json(sessions);
  } catch (error) {
    console.error('Error fetching sessions:', error);
    return NextResponse.json(
      { error: 'Failed to fetch sessions' },
      { status: 500 }
    );
  }
} 