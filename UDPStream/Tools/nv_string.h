#pragma once

#ifndef _NV_TYPES_
#include "nv_types.h"
#endif

struct nv_string {
private:
	u64 SSize;
	bool GC, SourceKeep;

	void New(u64 capacity, bool zero_size = false, bool internal = false) {
		Size = zero_size ? 0 : capacity;
		SSize = capacity + 1;
		Source = (str) malloc(SSize);
		*((u8*)(Source + Size)) = 0;
		GC = true;
		SourceKeep = internal;
	}
public:
	str Source;
	u64 Size;

	nv_string() { New(0); }

	nv_string(i8 c, u64 size = 1, bool internal = false) {
		Assert(size);
		New(size, false, internal);
		if(size > 1) { MemSet(Source, c, size); }
		else { Source[0] = c; }
	}

	nv_string(const str _source, bool internal = false) {
		New(RT_ArrayLen(_source), false, internal);
		MemCopy(Source, _source, Size);
	}

	template <typename AT, u32 len>
	nv_string(const AT(&_source)[len], bool internal = false) {
		u32 str_len = len / sizeof(AT) - 1;
		New(str_len, false, internal);
		MemCopy(Source, (AT*)_source, str_len);
	}

	nv_string(u64 capacity, bool zero_size = false, bool internal = false) {
		New(capacity, zero_size, internal);
	}

	nv_string(byte* _source, bool gc, bool internal = false) {
		if(gc) {
			New(RT_ArrayLen((str)_source), false, internal);
			MemCopy(Source, _source, Size);
		} else {
			Size = RT_ArrayLen((str)_source);
			SSize = 0;
			Source = (str)_source;
			SourceKeep = internal;
		}
		GC = gc;
	}

	

	nv_string(nv_string const& copy) {
		if(copy.SourceKeep) {
			MemCopy(this, (vptr*)&copy, sizeof(nv_string));
			SourceKeep = false;
		} else {
			New(copy.Size);
			MemCopy(Source, copy.Source, Size);
		}
	}

	~nv_string() {
		if(GC && !SourceKeep) free(Source);
	}

	void operator=(nv_string const& copy) {
		if(copy.SourceKeep) {
			this->~nv_string();
			MemCopy(this, (vptr)&copy, sizeof(nv_string));
			SourceKeep = false;
		} else {
			if(copy.Size < SSize) {
				Size = copy.Size;
				MemCopy(Source, copy.Source, Size + 1);
			} else {
				this->~nv_string();
				New(copy.Size);
				MemCopy(Source, copy.Source, Size);
			}
		}
	}

	template <typename AT, u32 len>
	void operator=(const AT(&_source)[len]) {
		u32 newSize = len / sizeof(AT) - 1;

		if(newSize < SSize) {
			Size = newSize;
			MemCopy(Source, (AT*)_source, Size + 1);
		} else {
			this->~nv_string();
			New(newSize);
			MemCopy(Source, (AT*)_source, Size);
		}
	}

	void operator=(cstr _source) {
		u64 newSize = RT_ArrayLen(_source);

		if(newSize < SSize) {
			Size = newSize;
			MemCopy(Source, (vptr)_source, Size + 1);
		} else {
			this->~nv_string();
			New(newSize);
			MemCopy(Source, (vptr)_source, Size);
		}
	}

	void operator=(i8 rval) {
		if(SSize == 2) {
			Source[0] = rval;
			Source[1] = 0;
			Size = 1;
		} else {
			u64 oldSize = Size;
			str _old_source = Source;

			New(2 * (Size + 1), true);
			if(oldSize > 0) MemCopy(Source, _old_source, oldSize);
			Source[oldSize++] = rval;
			Source[oldSize] = 0;
			Size = oldSize;

			free(_old_source);
		}
	}

	void operator=(byte* _source) {
		Source = (str)_source;
	}

	i32 Comparator(nv_string& rval) {
		return MemCmp_SSE_2(Source, rval.Source, MIN(Size, rval.Size) + 1);
	}

	bool operator<(const nv_string& rval) {
		return MemCmp_SSE_2(Source, rval.Source, MIN(Size, rval.Size) + 1) < 0;
	}

	bool operator>(const nv_string& rval) {
		return MemCmp_SSE_2(Source, rval.Source, MIN(Size, rval.Size) + 1) > 0;
	}

	bool operator==(const nv_string& rval) {
		return MemCmpEq_SSE_2(Source, rval.Source, MIN(Size, rval.Size) + 1);
	}

	template <typename AT, u32 len>
	bool operator==(const AT(&_source)[len]) {
		return MemCmpEq_SSE_2(Source, (str)_source, MIN(Size, len) + 1);
	}

	bool operator!=(const nv_string& rval) {
		return !MemCmpEq_SSE_2(Source, rval.Source, MIN(Size, rval.Size) + 1);
	}

	nv_string operator+(nv_string& rval) {
		nv_string Result(Size + rval.Size);
		MemCopy(Result.Source, Source, Size);
		MemCopy(Result.Source + Size, rval.Source, rval.Size);
		return Result;
	}

	nv_string operator+(str rval) {
		u64 rvalSize = RT_ArrayLen(rval);
		nv_string Result(Size + rvalSize);
		MemCopy(Result.Source, Source, Size);
		MemCopy(Result.Source + Size, rval, rvalSize);
		return Result;
	}

	template <typename AT, u32 len>
	nv_string operator+(const AT(&_source)[len]) {
		u64 rvalSize = len / sizeof(AT) - 1;
		nv_string Result(Size + rvalSize);
		MemCopy(Result.Source, Source, Size);
		MemCopy(Result.Source + Size, (AT*)_source, rvalSize);
		return Result;
	}

	friend nv_string operator+(cstr lval, nv_string& rval) {
		u64 lvalSize = RT_ArrayLen(lval);
		nv_string Result(false, lvalSize + rval.Size, true);
		MemCopy(Result.Source, (vptr)lval, lvalSize);
		MemCopy(Result.Source + lvalSize, rval.Source, rval.Size);
		return Result;
	}

	template <typename AT, u32 len>
	friend nv_string operator+(const AT(&_source)[len], nv_string const& rval) {
		u64 lvalSize = len / sizeof(AT) - 1;
		nv_string Result(lvalSize + rval.Size);
		MemCopy(Result.Source, (AT*)_source, lvalSize);
		MemCopy(Result.Source + lvalSize, rval.Source, rval.Size);
		return Result;
	}

	nv_string& operator+=(nv_string const& rval) {
		if(Size + rval.Size < SSize) {
			if(rval.Size > 0) {
				MemCopy(Source + Size, rval.Source, rval.Size + 1);
				Size += rval.Size;
			}
		} else {
			u64 oldSize = Size;
			str _old_source = Source;

			New(oldSize + rval.Size, false, SourceKeep);
			if(oldSize > 0) MemCopy(Source, _old_source, oldSize);
			MemCopy(Source + oldSize, rval.Source, rval.Size);

			free(_old_source);
		}
		return *this;
	}

	nv_string& operator+=(str rval) {
		u64 rvalSize = RT_ArrayLen(rval);
		if(Size + rvalSize < SSize) {
			if(rvalSize > 0) {
				MemCopy(Source + Size, rval, rvalSize + 1);
				Size += rvalSize;
			}
		} else {
			u64 oldSize = Size;
			str _old_source = Source;

			New(oldSize + rvalSize, false, SourceKeep);
			if(oldSize > 0) MemCopy(Source, _old_source, oldSize);
			MemCopy(Source + oldSize, rval, rvalSize);

			free(_old_source);
		}
		return *this;
	}

	template <typename AT, u32 len>
	nv_string& operator+=(const AT(&_source)[len]) {
		u64 rvalSize = len / sizeof(AT) - 1;
		if(Size + rvalSize < SSize) {
			if(rvalSize > 0) {
				MemCopy(Source + Size, (AT*)_source, rvalSize + 1);
				Size += rvalSize;
			}
		} else {
			u64 oldSize = Size;
			str _old_source = Source;

			New(oldSize + rvalSize, false, SourceKeep);
			if(oldSize > 0) MemCopy(Source, _old_source, oldSize);
			MemCopy(Source + oldSize, (AT*)_source, rvalSize);

			free(_old_source);
		}
		return *this;
	}

	nv_string& operator+=(i8 rval) {
		if(Size + 1 < SSize) {
			Source[Size++] = rval;
			Source[Size] = 0;
		} else {
			u64 oldSize = Size;
			str _old_source = Source;

			New(2 * (oldSize + 1), true, SourceKeep);
			if(oldSize > 0) MemCopy(Source, _old_source, oldSize);
			Source[oldSize++] = rval;
			Source[oldSize] = 0;
			Size = oldSize;

			free(_old_source);
		}
		return *this;
	}

	bool StartsWith(str start, u64 size, bool case_sensitive = true) {
		if(size > Size) return false;
		if(case_sensitive) {
			return MemCmpEq_SSE_2(Source, start, size);
		} else {
			u64 i = 0;
			while(i < size) {
				if(nv_tolower(Source[i]) == nv_tolower(start[i])) i++;
				else return false;
			}
		}
		return true;
	}


	template <typename AT, u32 len>
	bool StartsWith(const AT(&start)[len], bool case_sensitive = true) {
		return StartsWith((str)start, len / sizeof(AT) - 1, case_sensitive);
	}

	bool EndsWith(const str start, u64 size, bool case_sensitive = true) {
		if(size > Size) return false;
		if(case_sensitive) {
			return MemCmpEq_SSE_2(Source + (Size - size), start, size);
		} else {
			u64 i = 0;
			while(i < size) {
				if(nv_tolower(Source[Size - size + i]) == nv_tolower(start[i])) i++;
				else return false;
			}
		}
		return true;
	}

	template <typename AT, u32 len>
	bool EndsWith(const AT(&start)[len], bool case_sensitive = true) {
		return EndsWith((str)start, len / sizeof(AT) - 1, case_sensitive);
	}

	nv_string SubStr(u64 offset, i64 size = 0) {
		u64 newSize = 0;

		if(offset >= Size) offset = Size - 1;

		if(offset + size <= Size) {
			newSize = size;
		} else {
			newSize = 0;
		}

		nv_string Result(newSize);
		if(newSize > 0) MemCopy(Result.Source, Source + offset, newSize);

		return Result;
	}

	u64 Find(const nv_string& rval, u64 offset = 0)
	{
		return Find(rval.Source, offset);
	}
	
	u64 Find(str rval, u64 offset = 0) {
		u64 rvalSize = RT_ArrayLen(rval);
		if(Size < rvalSize) return -1;
		else if(rvalSize == 0) return -1;

		u64 i = offset;
		u64 cI = 0;

		while(i < Size) {
			while(cI < rvalSize && Source[i + cI] == rval[cI]) cI++;
			if(cI == rvalSize) return i;
			else cI = 0;
			i++;
		}
		return i;
	}

	template <typename AT, u32 len>
	u64 Find(const AT(&_source)[len], u64 offset = 0) {
		u64 rvalSize = len / sizeof(AT) - 1;
		if(Size < rvalSize) return -1;
		else if(rvalSize == 0) return -1;

		u64 i = offset;
		u64 cI = 0;

		while(i < Size) {
			while(cI < rvalSize && Source[i + cI] == _source[cI]) cI++;
			if(cI == rvalSize) return i;
			else cI = 0;
			i++;
		}
		return i;
	}

	nv_string Replace(const nv_string& rval, str _replace) {
		return Replace(rval.Source, _replace);
	}

	nv_string Replace(str _needle, str _replace) {
		nv_string Result;

		u64 offset = 0;
		u64 index = 0;
		u64 rvalSize = RT_ArrayLen(_needle);

		while (index < Size) {
			index = Find(_needle, offset);

			if (index < Size)
			{
				Result += SubStr(offset, index - offset);
				Result += _replace;
			}
			else
			{
				Result += SubStr(offset);
			}

			offset = index + rvalSize;
		}

		return Result;
	}

	template <typename AT, DWORD len>
	nv_string Replace(const AT(&_needle)[len], str _replace) {
		nv_string Result;

		u64 offset = 0;
		u64 index = 0;
		u64 rvalSize = len / sizeof(AT) - 1;

		while (index < Size) {
			index = Find(_needle, offset);

			if (index < Size)
			{
				Result += SubStr(offset, index - offset);
				Result += _replace;
			}
			else
			{
				Result += SubStr(offset);
			}

			offset = index + rvalSize;
		}

		return Result;
	}
	nv_string Trim() {
		u64 s = 0, e = Size;
		while(e > 0 && Source[--e] <= 32) {
		}
		if(Source[e] > 32)	e++;

		if(e > 0) {
			while(s < Size && Source[s] <= 32) {
				s++; e--;
			}
		}

		nv_string Result(e);
		if(e > 0) MemCopy(Result.Source, Source + s, e);

		return Result;
	}

	static nv_string Trim(str _source) {
		u64 s = 0, Size, e = Size = RT_ArrayLen(_source);
		while(e > 0 && _source[--e] <= 32) {
		}
		if(_source[e] > 32) e++;

		if(e > 0) {
			while(s < Size && _source[s] <= 32) {
				s++; e--;
			}
		}

		nv_string Result(e);
		if(e > 0) MemCopy(Result.Source, _source + s, e);

		return Result;
	}

	template <typename AT, u32 len>
	static nv_string Trim(const AT(&_source)[len]) {
		u64 s = 0, Size, e = Size = len / sizeof(AT) - 1;
		while(e > 0 && _source[--e] <= 32) {
		}
		if(_source[e] > 32) e++;

		if(e > 0) {
			while(s < Size && _source[s] <= 32) {
				s++; e--;
			}
		}

		nv_string Result(e);
		if(e > 0) MemCopy(Result.Source, (AT*)_source + s, e);

		return Result;
	}

	static nv_string FromVal(i32 val) {
		return FromVal((i64)val);
	}

	static nv_string FromVal(u32 val) {
		return FromVal((u64)val);
	}

	static nv_string FromVal(i64 val) {
		bool sign = val < 0;
		val = sign ? -val : val;

		byte i = 21;
		nv_string Result('0', 21);
		do {
			Result.Source[--i] = (val % 10) + '0';
		} while((val /= 10) > 0);

		if(sign) Result.Source[--i] = '-';

		return Result.SubStr(i, 21 - i);
	}

	static nv_string FromVal(u64 val) {
		byte i = 21;
		nv_string Result('0', 21);
		do {
			Result.Source[--i] = (val % 10) + '0';
		} while((val /= 10) > 0);

		return Result.SubStr(i, 21 - i);
	}

	static nv_string FromVal(f32 val, u64 precision = 6) {
		return FromVal((f64)val, precision);
	}

	static nv_string FromVal(f64 val, u64 precision = 9) {
		bool signe = val < 0.0;
		i64 i = signe ? i64(-val) : i64(val);
		f64 f = (signe ? -val : val) - i;

		nv_string Result = FromVal(signe ? -i : i);
		Result.SourceKeep = true;
		
		if(precision) {
			nv_string Float(precision + 1, true);
			Float += '.';

			byte p = 0;
			while(p++ < precision) {
				f *= 10.0;
				byte r = byte(f);
				Float += (r + '0');
				f -= r;
			}

			Result += Float;
		}

		return Result;
	}

	static u64 ToUIntInternal(str* rval) {
		u64 Result = 0;
		str At = *rval;
		while (*At && isspace(*At)) { At++; }
		while(*At >= '0' && *At <= '9') {
			Result = Result * 10 + (*At++ - '0');
		}
		*rval = At;
		return Result;
	}

	static u64 ToUInt(str rval) {
		return ToUIntInternal(&rval);
	}

	static i64 ToIntInternal(str* rval) {
		i64 Result = 0;
		str At = *rval;
		bool Sign = false;
		while (*At && isspace(*At)) { At++; }
		if(*At == '+') {
			At++;
		} else if(*At == '-') {
			Sign = true; At++;
		}
		while(*At >= '0' && *At <= '9') {
			Result = Result * 10 + (*At++ - '0');
		}
		*rval = At;
		if(Sign) return -Result;
		return Result;
	}

	static i64 ToInt(str rval) {
		return ToIntInternal(&rval);
	}

	static f64 ToFloatInternal(str* rval) {
		f64 Result = 0.0;
		str At = *rval;
		bool Sign = false;
		while (*At && isspace(*At)) { At++; }
		if(*At == '+') {
			At++;
		} else if(*At == '-') {
			Sign = true; At++;
		}
		while(*At >= '0' && *At <= '9') {
			Result = Result * 10 + (*At++ - '0');
		}
		
		char delim[2];
		GetLocaleInfo(LOCALE_NAME_USER_DEFAULT, LOCALE_SDECIMAL, delim, sizeof(char) * 2);

		if (*At == delim[0])
		{
			At++;
		}
		f64 Digit = 1.0;
		f64 Float = 0.0;
		while(*At >= '0' && *At <= '9') {
			Digit *= 10.0;
			Float = Float * 10.0 + (*At++ - '0');
		}
	
		Result += (Float / Digit);
		if (*At == 'e' || *At == 'E')
		{
			At++;

			if (*At == '-' || (*At >= '0' && *At <= '9'))
			{
				bool divide = false;

				if (*At == '+' || *At == '-')
				{
					if (*At == '-') divide = true;
					At++;
				}

				if (*At && isspace(*At))
				{
					Result = NAN;
				}
				else
				{
					if (*At >= '0' && *At <= '9')
					{
						int exp = 0;
						while (*At >= '0' && *At <= '9')
						{
							exp = exp * 10 + (*At++ - '0');
						}

						if (divide)
						{
							while (exp)
							{
								Result /= 10.0;
								exp--;
							}
						}
						else
						{
							while (exp)
							{
								Result *= 10.0;
								exp--;
							}
						}
					}
					else
					{
						Result = NAN;
					}
				}
			}
			else
			{
				Result = NAN;
			}
		}

		*rval = At;
		
		if(Sign) return -Result;
		return Result;
	}

	static f64 ToFloat(str rval) {
		return ToFloatInternal(&rval);
	}

	static nv_string FromAddress(u64 val, bool uc = false) {
		if(val == 0) {
			if(uc) return "0X0";
			else return "0x0";
		} else {
			byte* value = (byte*)&val;

			u32 i = 7;
			while(!value[i]) i--;

			cstr set = uc ? "0123456789ABCDEF" : "0123456789abcdef";
			nv_string Result(18, true, true);

			Result.Source[0] = '0';
			if(uc) Result.Source[1] = 'X';
			else Result.Source[1] = 'x';
			u32 len = 2;

			do {
				Result.Source[len++] = set[(value[i] / 16)];
				Result.Source[len++] = set[(value[i] % 16)];
			} while(i-- > 0);

			Result.Source[len] = 0;
			Result.Size = len;

			return Result;
		}
	}

	static u64 RT_ArrayLen(cstr _source) {
		if(!_source) return 0;
		cstr start = _source;
		while(*_source) {
			_source++;
		}
		return _source - start;
	}
};

template<typename T>
extern inline nv_string ToStr(T val) {
	return nv_string::FromVal(val);
}

template <typename AT, u32 len>
extern inline u32 StrLen(const AT(&)[len]) {
	return len / sizeof(AT) - 1;
}

extern inline u64 StrLen(str _source) {
	return nv_string::RT_ArrayLen(_source);
}




template<typename T> struct IsVar { static const byte Type = 101; static const byte Level = 0; };
template<> struct IsVar<bool> { static const byte Type = 0; static const byte Level = 0; };

template<> struct IsVar<u8> { static const byte Type = 1; static const byte Level = 0; };
template<> struct IsVar<const u8> { static const byte Type = 1; static const byte Level = 0; };
template<> struct IsVar<volatile u8> { static const byte Type = 1; static const byte Level = 0; };
template<> struct IsVar<volatile const u8> { static const byte Type = 1; static const byte Level = 0; };

template<> struct IsVar<u16> { static const byte Type = 2; static const byte Level = 0; };
template<> struct IsVar<const u16> { static const byte Type = 2; static const byte Level = 0; };
template<> struct IsVar<volatile u16> { static const byte Type = 2; static const byte Level = 0; };
template<> struct IsVar<volatile const u16> { static const byte Type = 2; static const byte Level = 0; };

template<> struct IsVar<u32> { static const byte Type = 3; static const byte Level = 0; };
template<> struct IsVar<const u32> { static const byte Type = 3; static const byte Level = 0; };
template<> struct IsVar<volatile u32> { static const byte Type = 3; static const byte Level = 0; };
template<> struct IsVar<volatile const u32> { static const byte Type = 3; static const byte Level = 0; };

template<> struct IsVar<unsigned long> { static const byte Type = 3; static const byte Level = 0; };
template<> struct IsVar<const unsigned long> { static const byte Type = 3; static const byte Level = 0; };
template<> struct IsVar<volatile unsigned long> { static const byte Type = 3; static const byte Level = 0; };
template<> struct IsVar<volatile const unsigned long> { static const byte Type = 3; static const byte Level = 0; };

template<> struct IsVar<u64> { static const byte Type = 4; static const byte Level = 0; };
template<> struct IsVar<const u64> { static const byte Type = 4; static const byte Level = 0; };
template<> struct IsVar<volatile u64> { static const byte Type = 4; static const byte Level = 0; };
template<> struct IsVar<volatile const u64> { static const byte Type = 4; static const byte Level = 0; };


template<> struct IsVar<i8> { static const byte Type = 5; static const byte Level = 0; };
template<> struct IsVar<const i8> { static const byte Type = 5; static const byte Level = 0; };
template<> struct IsVar<volatile i8> { static const byte Type = 5; static const byte Level = 0; };
template<> struct IsVar<volatile const i8> { static const byte Type = 5; static const byte Level = 0; };

template<> struct IsVar<i16> { static const byte Type = 6; static const byte Level = 0; };
template<> struct IsVar<const i16> { static const byte Type = 6; static const byte Level = 0; };
template<> struct IsVar<volatile i16> { static const byte Type = 6; static const byte Level = 0; };
template<> struct IsVar<volatile const i16> { static const byte Type = 6; static const byte Level = 0; };

template<> struct IsVar<i32> { static const byte Type = 7; static const byte Level = 0; };
template<> struct IsVar<const i32> { static const byte Type = 7; static const byte Level = 0; };
template<> struct IsVar<volatile i32> { static const byte Type = 7; static const byte Level = 0; };
template<> struct IsVar<volatile const i32> { static const byte Type = 7; static const byte Level = 0; };

template<> struct IsVar<long> { static const byte Type = 7; static const byte Level = 0; };
template<> struct IsVar<const long> { static const byte Type = 7; static const byte Level = 0; };
template<> struct IsVar<volatile long> { static const byte Type = 7; static const byte Level = 0; };
template<> struct IsVar<volatile const long> { static const byte Type = 7; static const byte Level = 0; };

template<> struct IsVar<i64> { static const byte Type = 8; static const byte Level = 0; };
template<> struct IsVar<const i64> { static const byte Type = 8; static const byte Level = 0; };
template<> struct IsVar<volatile i64> { static const byte Type = 8; static const byte Level = 0; };
template<> struct IsVar<volatile const i64> { static const byte Type = 8; static const byte Level = 0; };

template<> struct IsVar<f32> { static const byte Type = 9; static const byte Level = 0; };
template<> struct IsVar<const f32> { static const byte Type = 9; static const byte Level = 0; };
template<> struct IsVar<volatile f32> { static const byte Type = 9; static const byte Level = 0; };
template<> struct IsVar<volatile const f32> { static const byte Type = 9; static const byte Level = 0; };

template<> struct IsVar<f64> { static const byte Type = 10; static const byte Level = 0; };
template<> struct IsVar<const f64> { static const byte Type = 10; static const byte Level = 0; };
template<> struct IsVar<volatile f64> { static const byte Type = 10; static const byte Level = 0; };
template<> struct IsVar<volatile const f64> { static const byte Type = 10; static const byte Level = 0; };

template<> struct IsVar<nv_string> { static const byte Type = 11; static const byte Level = 0; };
template<> struct IsVar<const nv_string> { static const byte Type = 11; static const byte Level = 0; };
template<> struct IsVar<volatile nv_string> { static const byte Type = 11; static const byte Level = 0; };
template<> struct IsVar<volatile const nv_string> { static const byte Type = 11; static const byte Level = 0; };

template<typename T>
struct IsVar<T*> {
	static const byte Type = IsVar<T>::Type;
	static const byte Level = 1 + IsVar<T>::Level;
};

#pragma pack(push, 1)
struct fct_type {
	byte Type;
	byte Level;
	union {
		i64 ValueSI;
		u64 ValueUI;
		u8* Source;
		i8 ValueSI8;
		f32 ValueF32;
		f64 ValueF64;
	};
};
#pragma pack(pop)

extern inline void GetFctArgs(fct_type** args, u64 offset) {
	*args = nullptr;
}

template <typename ... Types>
extern inline void GetFctArgs(fct_type** args, u64 offset, nv_string& _f) {
	*args = (fct_type*)malloc(sizeof(fct_type) * (offset + 1));

	fct_type* ANON = (*args) + offset;
	ANON->Type = 11;
	ANON->Level = 1;
	ANON->ValueUI = 0;

	ANON->ValueUI = (u64)&_f;
}

template <typename ... Types>
extern inline void GetFctArgs(fct_type** args, u64 offset, nv_string& _f, Types&& ...types) {
	GetFctArgs(args, offset + 1, types...);

	fct_type* ANON = (*args) + offset;
	ANON->Type = 11;
	ANON->Level = 1;
	ANON->ValueUI = 0;

	ANON->ValueUI = (u64)&_f;
}

template <typename F>
extern inline void GetFctArgs(fct_type** args, u64 offset, F& _f) {
	*args = (fct_type*)malloc(sizeof(fct_type) * (offset + 1));
	IsVar<F> Var;

	fct_type* ANON = (*args) + offset;
	ANON->Type = Var.Type;
	ANON->Level = Var.Level;
	ANON->ValueUI = 0;

	if(Var.Type == 101) {
		ANON->ValueUI = (u64)&_f;
	} else {
		MemCopy(&ANON->ValueUI, (vptr)&_f, sizeof(F));
	}
}

template <typename F, typename ... Types>
extern inline void GetFctArgs(fct_type** args, u64 offset, F& _f, Types& ...types) {
	GetFctArgs(args, offset + 1, types...);

	IsVar<F> Var;

	fct_type* ANON = (*args) + offset;
	ANON->Type = Var.Type;
	ANON->Level = Var.Level;
	ANON->ValueUI = 0;

	if(Var.Type == 101) {
		ANON->ValueUI = (u64)&_f;
	} else {
		MemCopy(&ANON->ValueUI, &_f, sizeof(F));
	}
}

template <typename ... Types>
extern inline void SFormat(nv_string& Result, cstr _format, fct_type* _va_args) {
	Result.Size = 0;

	fct_type* va_args_sentinel = _va_args;

	cstr At = _format;
	while(*At) {
		if(*At == '%') {
			byte Justify = 0;
			u64 Padding = 0;
			u64 WidthSpec = 0;
			u64 PrecisionSpec = 7;

			At++;

			if(*At == '<') {
				Justify = 1; At++;
			} else if(*At == '-') {
				Justify = 2; At++;
			} else if(*At == '>') {
				Justify = 3; At++;
			}

			if(*At == '_') {
				fct_type* FTB = va_args_sentinel++;
				Padding = FTB->ValueUI;
				At++;
			}
			if(*At == '*') {
				fct_type* FTB = va_args_sentinel++;
				WidthSpec = FTB->ValueUI;
				At++;
			}
			if(*At == '.') {
				fct_type* FTB = va_args_sentinel++;
				PrecisionSpec = FTB->ValueUI;
				At++;
			}

			if(*At == '^' || *At == ' ' || *At == '\0') {
				fct_type* FTB = va_args_sentinel++;

				nv_string str_param;

				if(FTB->Level == 0) {
					if(FTB->Type == 101) {
						str_param = "[Object " + nv_string::FromAddress(FTB->ValueUI) + "]";
					} else if(FTB->Type == 0) {
						str_param = (FTB->ValueUI) ? "true" : "false";
					} else if(FTB->Type <= 4) {
						str_param = nv_string::FromVal(FTB->ValueUI);
					} else if(FTB->Type == 5) {
						str_param = FTB->ValueSI8;
					} else if(FTB->Type <= 8) {
						str_param = nv_string::FromVal(FTB->ValueSI);
					} else if(FTB->Type == 9) {
						str_param = nv_string::FromVal(FTB->ValueF32 + 0.00000005f, PrecisionSpec);
					} else if(FTB->Type == 10) {
						str_param = nv_string::FromVal(FTB->ValueF64 + 0.000000000000000005, PrecisionSpec);
					} 
				} else if(FTB->Level == 1) {
					if(FTB->Type == 1 || FTB->Type == 5) {
						str_param = (str)(FTB->Source);
					} else if(FTB->Type == 11) {
						str_param = *(nv_string*)(FTB->Source);
					} else {
						str_param = nv_string::FromAddress(FTB->ValueUI);
					}
				} else {
					str_param = nv_string::FromAddress(FTB->ValueUI);;
				}

				if(str_param.Size < WidthSpec) {
					if(Justify == 2) {
						u64 prefix_size = (WidthSpec - str_param.Size) / 2;
						Result += nv_string(Padding ? (i8)Padding : ' ', prefix_size);
						Result += str_param;
						Result += nv_string(Padding ? (i8)Padding : ' ', WidthSpec - prefix_size);
					} else {
						if(Justify <= 1) Result += str_param;
						Result += nv_string(Padding ? (i8)Padding : ' ', WidthSpec - str_param.Size);
						if(Justify == 3) Result += str_param;
					}
				} else if(WidthSpec && str_param.Size > WidthSpec) {
					Result += str_param.SubStr(str_param.Size - WidthSpec, WidthSpec);
				} else {
					Result += str_param;
				}
			
				if(*At == '\0') break;
				if(*At == '^') At++;
			} else {
				Assert(!"Invalid modifier ends the string format.");
			}
		} else if(*At == '\\') {
			At++;
			Result += *At++;
		} else {
			Result += *At++;
		}
	}
}

template <typename ... Types>
extern inline nv_string SFormat(cstr _format, Types&& ...types) {
	nv_string Result(256, true, false);

	fct_type* va_args = nullptr;
	GetFctArgs(&va_args, 0, types...);
	SFormat(Result, _format, va_args);
	free(va_args);

	return Result;
}

template <typename ... Types>
extern inline void SScan(str _source, str _format, fct_type* _va_args) {
	
	fct_type* va_args_sentinel = _va_args;

	str At = _format;
	str SAt = _source;

	while(*At) {
		if(*At == '%') {
			At++;
			switch(*At) {
				case 'c': {
					fct_type* FTB = va_args_sentinel++;

					Assert(FTB->Level);
					if(FTB->Type == 1 || FTB->Type == 5) {
						i8* param = (i8*)FTB->Source;
						*param = *SAt++;
					} else Assert(!"Invalid container type.");
				} break;
				case 'S': {
					At++;
					
					fct_type* FTB = va_args_sentinel++;

					Assert(FTB->Level);
					if(FTB->Type == 11) {
						nv_string* param = (nv_string*)FTB->Source;
						while(*SAt && *SAt != *At) {
							*param += *SAt++;
						}
					}
				} break;
				case 'd': {
					At++;

					fct_type* FTB = va_args_sentinel++;

					Assert(FTB->Level);
					if(FTB->Type == 2 || FTB->Type == 6) {
						u16* param = (u16*)FTB->Source;
						u64 value = nv_string::ToIntInternal(&SAt);
						Assert(value < (1LL << 16));
						*param = u16(value);
					} else if(FTB->Type == 3 || FTB->Type == 7) {
						u32* param = (u32*)FTB->Source;
						u64 value = nv_string::ToIntInternal(&SAt);
						Assert(value < (1LL << 32));
						*param = u32(value);
					} else if(FTB->Type == 4 || FTB->Type == 8) {
						u64* param = (u64*)FTB->Source;
						*param = nv_string::ToIntInternal(&SAt);
					} else Assert(!"Invalid container type.");
						
				} break;
				case 'f': {
					At++;

					fct_type* FTB = va_args_sentinel++;

					Assert(FTB->Level);
					if(FTB->Type == 9) {
						f32* param = (f32*)FTB->Source;
						*param = f32(nv_string::ToFloatInternal(&SAt));
					} else if(FTB->Type == 10) {
						f64* param = (f64*)FTB->Source;
						*param = nv_string::ToFloatInternal(&SAt);
					} else Assert(!"Invalid container type.");
				} break;
				default: Assert(!"Unrecognized format specifier."); break;
			}
		} 
		else if (*SAt && *SAt == *At)
		{
			SAt++; At++;
		}
		else if (*SAt && isspace(*SAt))
		{
			SAt++;
		}
		else
		{
			if (*SAt == '\0')
			{
				Assert(!"Premature stream end.");
				break;
			}

			if (*SAt++ != *At++)
			{
				Assert(!"Format doesn't match the source.");
				break;
			}
		}

	}
}

template <typename F>
extern inline void IsPointer(F& _f) {
	IsVar<F> Var;
	Assert(Var.Level > 0);
}
template <typename F, typename ... Types>
extern inline void IsPointer(F& _f, Types& ...types) {
	IsVar<F> Var;
	Assert(Var.Level > 0);
	IsPointer(types...);
}

template <typename ... Types>
extern inline void SScan(str _source, str _format, Types ...types) {
#if !BUILD
	IsPointer(types...);
#endif

	fct_type* va_args = nullptr;
	GetFctArgs(&va_args, 0, types...);
	SScan(_source, _format, va_args);
	free(va_args);
}
