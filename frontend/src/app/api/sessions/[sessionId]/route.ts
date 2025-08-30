import { NextRequest, NextResponse } from 'next/server';

export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ sessionId: string }> }
) {
  try {
    const { sessionId } = await params;
    const token = request.headers.get('authorization')?.replace('Bearer ', '') || 
                  request.cookies.get('token')?.value;
    
    console.log('Session Details API - Token present:', !!token);
    console.log('Session Details API - Session ID:', sessionId);
    
    if (!token) {
      return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
    }

    const pythonUrl = `${process.env.NEXT_PUBLIC_PYTHON_API_URL}/sessions/${sessionId}`;
    console.log('Session Details API - Calling Python backend:', pythonUrl);

    const response = await fetch(pythonUrl, {
      headers: {
        'Authorization': `Bearer ${token}`,
        'Content-Type': 'application/json',
      },
    });

    console.log('Session Details API - Python response status:', response.status);

    if (!response.ok) {
      const errorText = await response.text();
      console.error('Session Details API - Python error response:', errorText);
      if (response.status === 404) {
        return NextResponse.json({ error: 'Session not found' }, { status: 404 });
      }
      throw new Error(`Failed to fetch session: ${response.statusText}`);
    }

    const sessionDetails = await response.json();
    console.log('Session Details API - Success');
    return NextResponse.json(sessionDetails);
  } catch (error) {
    console.error('Error fetching session details:', error);
    return NextResponse.json(
      { error: 'Failed to fetch session details' },
      { status: 500 }
    );
  }
}

export async function DELETE(
  request: NextRequest,
  { params }: { params: Promise<{ sessionId: string }> }
) {
  try {
    const { sessionId } = await params;
    const token = request.headers.get('authorization')?.replace('Bearer ', '') || 
                  request.cookies.get('token')?.value;
    
    if (!token) {
      return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
    }

    const response = await fetch(`${process.env.NEXT_PUBLIC_PYTHON_API_URL}/sessions/${sessionId}`, {
      method: 'DELETE',
      headers: {
        'Authorization': `Bearer ${token}`,
        'Content-Type': 'application/json',
      },
    });

    if (!response.ok) {
      if (response.status === 404) {
        return NextResponse.json({ error: 'Session not found' }, { status: 404 });
      }
      throw new Error(`Failed to end session: ${response.statusText}`);
    }

    const result = await response.json();
    return NextResponse.json(result);
  } catch (error) {
    console.error('Error ending session:', error);
    return NextResponse.json(
      { error: 'Failed to end session' },
      { status: 500 }
    );
  }
} 