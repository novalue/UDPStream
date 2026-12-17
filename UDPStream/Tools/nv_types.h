#pragma once

#ifndef _NV_TYPES_H
#define _NV_TYPES_H

#include <sal.h>
#include <stdint.h>

typedef unsigned __int8 u8;
typedef unsigned __int16 u16;
typedef unsigned __int32 u32;
typedef unsigned __int64 u64;

typedef __int8 i8;
typedef __int16 i16;
typedef __int32 i32;
typedef __int64 i64;

typedef u8 byte;

typedef float f32;
typedef double f64;

typedef void* vptr;
typedef char* str;
typedef char* va_list;
typedef char const* cstr;

typedef vptr HGDIOBJ;

#ifndef _WINDOWS_
typedef i64(__stdcall* PROC)();
typedef struct { int unused; } *IntPtr;
#endif

typedef enum: uint8_t {
	SIG_CLOSE,
	SIG_RUNNING,
	SIG_IDLE
} SIGNAL;

enum NatureType: uint8_t {
	NT_WORLD,
	NT_ITEM,
	NT_LIGHTING,
	NT_TRIGGER,
	NT_SKYBOX,
	NT_PLAYER,
	NT_ENEMY,
	NT_NPC
};

#define __DECLIMPORT	__declspec(dllimport)
#define __DECLEXPORT	__declspec(dllexport)
#define __DECLNOALIAS	__declspec(noalias)
#define __DECLRESTRICT	__declspec(restrict)
#define Align(VALUE)	__declspec(align(VALUE))

#define MIN(A, B) ((A) < (B) ? (A) : (B))
#define MAX(A, B) ((A) > (B) ? (A) : (B))
#define MIN64(A, B) ((A) < (B) ? (A) : (B)) * 1LL
#define MAX64(A, B) ((A) > (B) ? (A) : (B)) * 1LL

#define ABS(A) ((A) < 0 ? -(A) : (A))

#define Kilobytes(value) ((value) * 1024)
#define Megabytes(value) (Kilobytes(value) * 1024LL)
#define Gigabytes(value) (Megabytes(value) * 1024LL)

#define ARR_SIZE(var) (sizeof(var) / sizeof(var[0]))

#define PI 3.1415926f
#define MIN_FLOAT -3.4e38
#define MAX_FLOAT 3.4e38

#define WHEEL_DELTA         120

#define GET_MOUSE_X(l)		((i16)LOWORD(l))
#define GET_MOUSE_Y(l)		((i16)HIWORD(l))
#define GET_WHEEL_DELTA(w)	((i16)HIWORD(w))

#ifndef _WINDOWS_
#define MAKEWORD(a, b)      ((u16)(((byte)(((u64)(a)) & 0xff)) | ((u16)((byte)(((u64)(b)) & 0xff))) << 8))
#define MAKELONG(a, b)      ((i32)(((u16)(((u64)(a)) & 0xffff)) | ((u32)((u16)(((u64)(b)) & 0xffff))) << 16))
#define LOWORD(l)           ((u16)(((u64)(l)) & 0xffff))
#define HIWORD(l)           ((u16)((((u64)(l)) >> 16) & 0xffff))
#define LOBYTE(w)           ((byte)(((u64)(w)) & 0xff))
#define HIBYTE(w)           ((byte)((((u64)(w)) >> 8) & 0xff))

#define DECLARE_HANDLE(Name) typedef IntPtr Name;

DECLARE_HANDLE(HDC);
DECLARE_HANDLE(HRGN);
DECLARE_HANDLE(HGLRC);
DECLARE_HANDLE(HINSTANCE);
DECLARE_HANDLE(HWND);
DECLARE_HANDLE(HICON);
DECLARE_HANDLE(HBRUSH);
DECLARE_HANDLE(HMENU);

typedef HICON HCURSOR;
typedef HINSTANCE HMODULE;
typedef u32 PTHREAD;

#else
typedef DWORD PTHREAD;

#include <math.h>
#include <intrin.h>
#include <time.h>

#endif

#if BUILD
#define Assert(...) 
#define IACA_VC64_START
#define IACA_VC64_END
#else
#define Assert(Expression) if(!(Expression)) __debugbreak()
#define IACA_VC64_START _mm_mfence(); __writegsbyte(111, 111);
#define IACA_VC64_END _mm_mfence(); __writegsbyte(222, 222);
#endif

struct mutex {
	mutex() {
		Parent = nullptr;
		Current = nullptr;
	}
	volatile long X = 0;
	void Lock() {
		ticket* T = new ticket();
		T->P = _InterlockedExchangePointer((void* volatile*)&Current, T);
		_InterlockedIncrement(&X);

		// Note(Iulian): Prevent blocking mutex by identifying the Unlock missing,
		//               It checks if the mutex wasn't locked more than 100 times,
		//               which would make a long waiting list(maybe even infinite)
		Assert(X < 100);
		while (_InterlockedCompareExchangePointer((void* volatile*)&Parent, T->P, T->P) != T->P) {}
		Transit = T;
	}

	void Unlock() {
		_InterlockedDecrement(&X);
		delete(Parent);
		if (_InterlockedCompareExchangePointer((void* volatile*)&Current, nullptr, Transit) == Transit) {
			delete(Transit);
			Parent = nullptr;
		}
		else {
			Parent = Transit;
		}
	}

private:
	struct ticket { vptr P; };
	ticket* Parent, * Transit;
	volatile ticket* Current;
};

/*
struct mutex {
	mutex() {
		Order = 0;
		NOrder = 0;
		COrder = 0;
	}
	void Lock() {
		long O = _InterlockedIncrement(&Order);

		while(_InterlockedCompareExchange(&NOrder, -1, O - 1) != O - 1) {}
		COrder = O;
	}

	void Unlock() {
		if(COrder) {
			Assert(Order < 1000);
			if(_InterlockedCompareExchange(&Order, 0, COrder) == COrder) {
				COrder = 0;
				NOrder = 0;
			} else {
				NOrder = _InterlockedExchange(&COrder, 0);
			}
		}
	}

private:
	volatile long Order, NOrder, COrder;
};
*/

/*
struct mutex {
	volatile char GuardKey;

	void Lock() { while(_InterlockedCompareExchange8(&GuardKey, 1, 0) == 1) {} }
	void Wait() { while(GuardKey) {} }
	void Unlock() { GuardKey = 0; }
};
*/

static u64 rand_seed = __rdtsc();
extern inline f32 random(f32 upper_bound) { 
	rand_seed = rand_seed * 1103515245 + __rdtsc();
	return upper_bound * f32(f64(rand_seed % 1103515245) / 1103515245.0);
}

extern inline i32 nv_atoi(str val) {
	i32 Result = 0;
	str At = val;
	bool Sign = false;
	if(*At == '+') { At++; } else if(*At == '-') { Sign = true; At++; }
	while(*At >= '0' && *At <= '9') {
		Result = Result * 10 + (*At++ - '0');
	}
	if(Sign) return -Result;
	return Result;
}

extern inline i32 nv_toupper(byte c) {
	if('a' <= c && c <= 'z') {
		return 'A' + (c - 'a');
	}
	return c;
}

extern inline i32 nv_tolower(byte c) {
	if('A' <= c && c <= 'Z') {
		return 'a' + (c - 'A');
	}
	return c;
}

extern inline vptr MemAlloc(u64 size, u64 align = 0) {
	if(align) return _aligned_malloc(size, align);
	return malloc(size);
}
extern inline void MemFree(vptr p, bool aligned = false) {
	if(aligned) _aligned_free(p);
	else free(p);
}

extern inline void MemCopy(vptr _dest, vptr _source, u64 leftSize) {
	Assert(_source);
	Assert(_dest);
	__movsb((byte*) _dest, (byte*) _source, leftSize);
}

extern inline void MemZero(vptr _dest, u64 leftSize) {
	Assert(_dest);
	__stosb((byte*) _dest, 0, leftSize);
}

extern inline void MemSet(vptr _dest, byte val, u64 leftSize) {
	Assert(_dest);
	__stosb((byte*) _dest, val, leftSize);
}

// NOTE(Iulian): This functions has the same performances as the SSE 2 version
extern inline bool MemCmpEq_SSE_4_2(vptr _left, vptr _right, u64 size) {
	Assert(_left);
	Assert(_right);

	byte* l = (byte*)_left;
	byte* r = (byte*)_right;

	u64 leftSize = size;

	while(leftSize >= 16) {
		__m128i dx1 = _mm_loadu_si128((__m128i*) l);
		__m128i dx2 = _mm_loadu_si128((__m128i*) r);
		if(_mm_movemask_epi8(_mm_cmpeq_epi8(dx1, dx2)) == 0xffff) {
			l += 16;
			r += 16;
			leftSize -= 16;
		} else return false;
	}

	if(leftSize > 0) {
		__m128i dx1 = _mm_loadu_si128((__m128i*) l);
		__m128i dx2 = _mm_loadu_si128((__m128i*) r);

		u32 left = (u32)leftSize;
		__m128i C = _mm_cmpestrm(dx1, left, dx2, left,
								 _SIDD_UBYTE_OPS |
								 _SIDD_CMP_EQUAL_EACH |
								 _SIDD_UNIT_MASK);
		i32 index = _mm_cmpestri(C, left, _mm_setzero_si128(), left,
								 _SIDD_UBYTE_OPS |
								 _SIDD_CMP_EQUAL_EACH |
								 _SIDD_LEAST_SIGNIFICANT);
		return index >= leftSize;
	}
	return true;
}

// NOTE(Iulian): This functions has the same performances as the SSE 2 version
extern inline i32 MemCmp_SSE_4_2(vptr _left, vptr _right, u64 size) {
	Assert(_left);
	Assert(_right);


	//IACA_VC64_START
	u64 leftSize = size;

	byte* l = (byte*)_left;
	byte* r = (byte*)_right;

	while(leftSize >= 16) {
		__m128i dx1 = _mm_loadu_si128((__m128i*) l);
		__m128i dx2 = _mm_loadu_si128((__m128i*) r);
		if(_mm_movemask_epi8(_mm_cmpeq_epi8(dx1, dx2)) == 0xffff) {
			l += 16;
			r += 16;
			leftSize -= 16;
		} else break;
	}

	if(leftSize > 0) {
		__m128i dx1 = _mm_loadu_si128((__m128i*) l);
		__m128i dx2 = _mm_loadu_si128((__m128i*) r);

		u32 left = (u32)leftSize;
		__m128i C = _mm_cmpestrm(dx1, left, dx2, left,
								 _SIDD_UBYTE_OPS |
								 _SIDD_CMP_EQUAL_EACH |
								 _SIDD_UNIT_MASK);
		i32 index = _mm_cmpestri(C, left, _mm_setzero_si128(), left,
								 _SIDD_UBYTE_OPS |
								 _SIDD_CMP_EQUAL_EACH |
								 _SIDD_LEAST_SIGNIFICANT);
		byte A = l[index];
		byte B = r[index];

		if(A != B) {
			return A < B ? -1 : 1;
		}
	}

	//IACA_VC64_END
	return 0;
}

extern inline bool MemCmpEq_SSE_2(vptr _left, vptr _right, u64 size) {
	Assert(_left);
	Assert(_right);

	byte* l = (byte*)_left;
	byte* r = (byte*)_right;

	u64 leftSize = size;

	while(leftSize >= 16) {
		__m128i dx1 = _mm_loadu_si128((__m128i*) l);
		__m128i dx2 = _mm_loadu_si128((__m128i*) r);
		if(_mm_movemask_epi8(_mm_cmpeq_epi8(dx1, dx2)) == 0xffff) {
			l += 16;
			r += 16;
			leftSize -= 16;
		} else return false;
	}

	if(leftSize > 0) {
		struct dummy_mask {
			__m128i Zero = _mm_setzero_si128();
			__m128i One = _mm_set1_epi32(0xffffffff);
		} MASK;

		__m128i dx1 = _mm_loadu_si128((__m128i*) l);
		__m128i dx2 = _mm_loadu_si128((__m128i*) r);

		__m128i Cmp = _mm_cmpeq_epi8(dx1, dx2);
		__m128i Mask = _mm_loadu_si128((__m128i*) ((byte*) &MASK + (16 - leftSize)));

		return _mm_movemask_epi8(_mm_or_si128(Cmp, Mask)) == 0xffff;
	}
	return true;
}

extern inline i32 MemCmp_SSE_2(vptr _left, vptr _right, u64 size) {
	Assert(_left);
	Assert(_right);

	byte* l = (byte*) _left;
	byte* r = (byte*) _right;

	u64 leftSize = size;

	while(leftSize >= 16) {
		__m128i dx1 = _mm_loadu_si128((__m128i*) l);
		__m128i dx2 = _mm_loadu_si128((__m128i*) r);
		if(_mm_movemask_epi8(_mm_cmpeq_epi8(dx1, dx2)) == 0xffff) {
			l += 16;
			r += 16;
			leftSize -= 16;
		} else break;
	}

	if(leftSize > 0) {
		struct dummy_mask {
			__m128i One = _mm_set1_epi32(0xffffffff);
			__m128i Zero = _mm_setzero_si128();
		} MASK;

		__m128i dx1 = _mm_loadu_si128((__m128i*) l);
		__m128i dx2 = _mm_loadu_si128((__m128i*) r);

		__m128i Mask = _mm_loadu_si128((__m128i*) ((byte*) &MASK + (16 - MIN(leftSize, 16))));
		
		dx1 = _mm_and_si128(dx1, Mask);
		dx2 = _mm_and_si128(dx2, Mask);
		__m128i CmpEq = _mm_cmpeq_epi8(dx1, dx2);
		if(_mm_movemask_epi8(CmpEq) != 0xffff) {
			__m128i CmpLt = _mm_cmplt_epi8(dx1, dx2);
			return _mm_movemask_epi8(CmpLt) ? -1 : 1;
		}
	}

	return 0;
}

#endif