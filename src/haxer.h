#ifndef HAXER_H
#define HAXER_H

namespace hax
{
	#define PUSH_eax		0x50
	#define PUSH_imm32		0x68
	#define PUSH_imm16		0x66,0x68	/* intentionally without parentheses */
	#define PUSH_imm8		0x6A
	#define NOP				0x90
	#define PUSHFD			0x9C
	#define RET				0xC3
	#define CALL_rel32		0xE8
	#define JMP_rel32		0xE9
	#define JMP_rel8		0xEB
	#define CALL_m32		0xFF,0x15
	#define JMP_m32			0xFF,0x25
	#define ADD_esp			0x83,0xC4
	#define XOR_edi_edi		0x33,0xF6
	#define XOR_esi_esi		0x33,0xFF

	//////////////////////////////////////////////////////////////////////////////////////////

	template<typename T>
	inline T VALUE_AT(const void* p)				{ return *static_cast<const T*>(p); }
	inline char CHAR_AT(const void* p)				{ return VALUE_AT<char>(p);	}
	inline unsigned char BYTE_AT(const void* p)		{ return VALUE_AT<unsigned char>(p); }
	inline bool BOOL_AT(const void* p)				{ return VALUE_AT<bool>(p); }
	inline short SHORT_AT(const void* p)			{ return VALUE_AT<short>(p); }
	inline unsigned short WORD_AT(const void* p)	{ return VALUE_AT<unsigned short>(p); }
	inline int INT_AT(const void* p)				{ return VALUE_AT<int>(p); }
	inline unsigned long DWORD_AT(const void* p)	{ return VALUE_AT<unsigned long>(p); }
	inline float FLOAT_AT(const void* p)			{ return VALUE_AT<float>(p); }
	inline double DOUBLE_AT(const void* p)			{ return VALUE_AT<double>(p); }
	template<typename T>
	inline T* PTR_AT(const void* p)					{ return p ? VALUE_AT<T*>(p) : nullptr; }

	template<typename T>
	inline void SET_VALUE_AT(void* p, T v)		{ *static_cast<T*>(p) = v; }
	template<typename T>
	inline void SAFE_SET_VALUE_AT(void* p, T v)	{ if (p) SET_VALUE_AT(p, v); }

	template<typename T>
	inline T* PTR_OS(void* p, int os)					{ return p ? reinterpret_cast<T*>(static_cast<unsigned char*>(p) + os) : nullptr; }
	template<typename T>
	inline const T* PTR_OS(const void* p, int os)		{ return p ? reinterpret_cast<const T*>(static_cast<const unsigned char*>(p) + os) : nullptr; }
	inline void* PTR_OS(void* p, int os)				{ return PTR_OS<void>(p, os); }
	inline const void* PTR_OS(const void* p, int os)	{ return PTR_OS<void>(p, os); }

	template<typename T>
	inline T VALUE_AT(const void* p, int os)				{ return *PTR_OS<T>(p, os);	}
	inline char CHAR_AT(const void* p, int os)				{ return VALUE_AT<char>(p, os);	}
	inline unsigned char BYTE_AT(const void* p, int os)		{ return VALUE_AT<unsigned char>(p, os); }
	inline bool BOOL_AT(const void* p, int os)				{ return VALUE_AT<bool>(p, os); }
	inline short SHORT_AT(const void* p, int os)			{ return VALUE_AT<short>(p, os); }
	inline unsigned short WORD_AT(const void* p, int os)	{ return VALUE_AT<unsigned short>(p, os); }
	inline int INT_AT(const void* p, int os)				{ return VALUE_AT<int>(p, os); }
	inline unsigned long DWORD_AT(const void* p, int os)	{ return VALUE_AT<unsigned long>(p, os); }
	inline float FLOAT_AT(const void* p, int os)			{ return VALUE_AT<float>(p, os); }
	inline double DOUBLE_AT(const void* p, int os)			{ return VALUE_AT<double>(p, os); }

	template<typename T>
	inline T* PTR_AT(const void* p, int os)								{ return (p) ? PTR_AT<T>(PTR_OS<const void*>(p, os)) : nullptr; }
	template<typename T>
	inline T* PTR_AT(const void* p, int os1, int os2)					{ return PTR_AT<T>(PTR_AT<void*>(p, os1), os2); }
	template<typename T>
	inline T* PTR_AT(const void* p, int os1, int os2, int os3)			{ return PTR_AT<T>(PTR_AT<void*>(p, os1, os2), os3); }
	template<typename T>
	inline T* PTR_AT(const void* p, int os1, int os2, int os3, int os4)	{ return PTR_AT<T>(PTR_AT<void*>(p, os1, os2, os3), os4); }

	inline void* PTR_AT(const void* p)										{ return PTR_AT<void*>(p); }
	inline void* PTR_AT(const void* p, int os1)								{ return PTR_AT<void*>(p, os1); }
	inline void* PTR_AT(const void* p, int os1, int os2)					{ return PTR_AT<void*>(p, os1, os2); }
	inline void* PTR_AT(const void* p, int os1, int os2, int os3)			{ return PTR_AT<void*>(p, os1, os2, os3); }
	inline void* PTR_AT(const void* p, int os1, int os2, int os3, int os4)	{ return PTR_AT<void*>(p, os1, os2, os3, os4); }

	template<typename T>
	inline void SET_VALUE_AT(void* p, int os, T v)		{ *PTR_OS<T>(p, os) = v; }
	template<typename T>
	inline void SAFE_SET_VALUE_AT(void* p, int os, T v)	{ if (p) SET_VALUE_AT(p, os, v); }

	// C++ object helpers (for objects created by host process)
	namespace obj
	{
		const void* GetVirtualMethod(const void* pObject, unsigned long dwIndex);

		// Assumes the object has a virtual destructor as the first virtual method
		void DeleteVirtualObject(void* pObject);

		template<class T>
		class VirtualObjectPtr
		{
		public:
			VirtualObjectPtr(T* p) : m_p(p)	{}
			~VirtualObjectPtr()				{ if (m_p) obj::DeleteVirtualObject(m_p); }

			inline bool IsNull() const		{ return m_p == nullptr; }
			inline bool IsNotNull() const	{ return !IsNull(); }
			T* operator->() const			{ return m_p; }

		private:
			T* m_p;
		};
	}


	/**
	 * ProcPtr is a non-virtual value base class, wrapping a single pointer to an object in process memory.
	 * The process normally owns the object and is responsible for creating and deleting it.
	 * Ideally the object struct/class definition is repeated and its offsets are used, but if only a few
	 * members of a large object are needed, ProcPtr is more convenient.
	 * Subclasses can add methods to access object members at certain offsets with help of Value/SetValue methods.
	 */
	class ProcPtr
	{
	protected:
		ProcPtr(void* p) : m_p(p) {}

	public:
		operator void*() const	{ return m_p; }

		inline bool IsNull() const		{ return m_p == nullptr; }
		inline bool IsNotNull() const	{ return !IsNull(); }

		template<typename T>
		inline T Value(int os) const				{ return VALUE_AT<T>(m_p, os); }
		inline char Char(int os) const				{ return CHAR_AT(m_p, os); }
		inline unsigned char Byte(int os) const		{ return BYTE_AT(m_p, os); }
		inline bool Bool(int os) const				{ return BOOL_AT(m_p, os); }
		inline short Short(int os) const			{ return SHORT_AT(m_p, os); }
		inline unsigned short Word(int os) const	{ return WORD_AT(m_p, os); }
		inline int Int(int os) const				{ return INT_AT(m_p, os); }
		inline unsigned long Dword(int os) const	{ return DWORD_AT(m_p, os); }
		inline float Float(int os) const			{ return FLOAT_AT(m_p, os); }
		inline double Double(int os) const			{ return DOUBLE_AT(m_p, os); }
		template<typename T>
		inline T* Ptr(int os) const					{ return PTR_AT<T>(m_p, os); }
		inline void* Ptr(int os) const				{ return PTR_AT(m_p, os); }
		inline const char* CStr(int os) const		{ return Ptr<char>(os); }

		template<typename T>
		inline void SetValue(int os, T v) const		{ SET_VALUE_AT(m_p, os, v); }
		template<typename T>
		inline void SafeSetValue(int os, T v) const	{ SAFE_SET_VALUE_AT(m_p, os, v); }

		inline const void* GetVirtualMethod(unsigned long dwIndex) const { return obj::GetVirtualMethod(m_p, dwIndex); }
		inline void VirtualDelete() const { obj::DeleteVirtualObject(m_p); }

	protected:
		void* m_p;
	};


	//////////////////////////////////////////////////////////////////////////////////////////

	// caller clean-up, first 2 args in ecx and edx
	template<typename F, typename T, typename U, typename V>
	inline void CallFastCdeclFunc(F fp, T a1, U a2, V a3)
	{
		__asm
		{
			push ecx
			push edx
			push a3
			mov edx, a2
			mov ecx, a1
			call fp
			add esp, 4
			pop edx
			pop ecx
		}
	}

	// caller clean-up, first 2 args in ecx and edx
	template<typename F, typename T, typename U, typename V, typename W>
	inline void CallFastCdeclFunc(F fp, T a1, U a2, V a3, W a4)
	{
		__asm
		{
			push ecx
			push edx
			push a4
			push a3
			mov edx, a2
			mov ecx, a1
			call fp
			add esp, 8
			pop edx
			pop ecx
		}
	}


	typedef void (*FUNCPTR)();
	extern void Stub();
	extern FUNCPTR fpStub;

	#define NAKED_FUNC(func)	__declspec(naked) void func()
	#define HOOK_FUNC(func)		_hook_##func
	#define CALLBACK_FUNC(func)	static void func()

	#define CALLBACK_FUNC_CHANGE_PARAM(func, type, arg)	type __cdecl func(type arg)

	// doesn't call original
	#define DEFINE_HOOK_FUNC_REPLACE(func)				\
		CALLBACK_FUNC(func);							\
		static NAKED_FUNC(HOOK_FUNC(func))				\
		{												\
			__asm pushfd								\
			__asm pushad								\
			__asm call func								\
			__asm popad									\
			__asm popfd									\
			__asm retn									\
		}

	#define DEFINE_CALLBACK_FUNC_REPLACE(func)			\
		DEFINE_HOOK_FUNC_REPLACE(func);					\
		CALLBACK_FUNC(func)

	// will always work, also with jmp, small overhead
	#define DEFINE_HOOK_FUNC(func)						\
		CALLBACK_FUNC(func);							\
		static NAKED_FUNC(HOOK_FUNC(func))				\
		{												\
			__asm push 0x13371337						\
			__asm pushfd								\
			__asm pushad								\
			__asm call func								\
			__asm popad									\
			__asm popfd									\
			__asm retn									\
		}

	#define DEFINE_CALLBACK_FUNC(func)					\
		DEFINE_HOOK_FUNC(func);							\
		CALLBACK_FUNC(func)

	// WARNING: won't work for functions that accept arguments on the stack!
	#define DEFINE_HOOK_FUNC_AFTER(func)				\
		CALLBACK_FUNC(func);							\
		static NAKED_FUNC(HOOK_FUNC(func))				\
		{												\
			__asm call dword ptr [fpStub]				\
			__asm pushfd								\
			__asm pushad								\
			__asm call func								\
			__asm popad									\
			__asm popfd									\
			__asm retn									\
		}

	#define DEFINE_CALLBACK_FUNC_AFTER(func)			\
		DEFINE_HOOK_FUNC_AFTER(func);					\
		CALLBACK_FUNC(func)

	// will always work, but has more overhead
	#define DEFINE_HOOK_FUNC_AFTER_SAFE(func)			\
		CALLBACK_FUNC(func);							\
		static NAKED_FUNC(HOOK_FUNC(func))				\
		{												\
			__asm	push eax							\
			__asm	call $+5							\
			__asm	pop eax								\
			__asm	add eax, 0xf						\
			__asm	mov dword ptr [esp+4], eax			\
			__asm	pop eax								\
			__asm	jmp dword ptr [fpStub]				\
			__asm	pushfd								\
			__asm	pushad								\
			__asm	call func							\
			__asm	popad								\
			__asm	popfd								\
			__asm	push 0x13371337						\
			__asm	retn								\
		}

	#define DEFINE_CALLBACK_FUNC_AFTER_SAFE(func)		\
		DEFINE_HOOK_FUNC_AFTER_SAFE(func);				\
		CALLBACK_FUNC(func)


	#define DEFINE_HOOK_FUNC_CHANGE_PARAM(func, argidx, type)	\
		CALLBACK_FUNC_CHANGE_PARAM(func, type, param);	\
		static NAKED_FUNC(HOOK_FUNC(func))				\
		{												\
			__asm	jmp l2								\
			__asm	l1:									\
			__asm	jmp dword ptr [fpStub]				\
			__asm	l2:									\
			__asm	mov eax, [esp+4+4*argidx]			\
			__asm	push ebx							\
			__asm	push ecx							\
			__asm	push edx							\
			__asm	push esi							\
			__asm	push edi							\
			__asm	push eax							\
			__asm	call func							\
			__asm	add esp, 4							\
			__asm	pop edi								\
			__asm	pop esi								\
			__asm	pop edx								\
			__asm	pop ecx								\
			__asm	pop ebx								\
			__asm	mov [esp+4+4*argidx], eax			\
			__asm	jmp l1								\
		}

	#define DEFINE_CALLBACK_FUNC_CHANGE_PARAM(func, argidx, type, param)	\
		DEFINE_HOOK_FUNC_CHANGE_PARAM(func, argidx, type);					\
		CALLBACK_FUNC_CHANGE_PARAM(func, type, param)


	/**
	 * ProcessMemory rebases 32-bit executable addresses to memory addresses.
	 * If the executable uses dynamic rebasing, the memory addresses will be different in each new process.
	 * Use SetAddr(var, addr) to easily assign your pointer variables with 32-bit unsigned integer values,
	 * based on the executable address. The address will be rebased and the type of your pointer variable
	 * is automatically inferred.
	 */
	class ProcessMemory
	{
	public:
		ProcessMemory(unsigned long dwBase = 0x400000);

		template<typename T>
		inline T* Addr(void* pAddr)
		{
			return reinterpret_cast<T*>(
				reinterpret_cast<unsigned char*>(m_dwActualBase) + (static_cast<unsigned char*>(pAddr) - reinterpret_cast<unsigned char*>(m_dwBase))
			);
		}

		template<typename T>
		inline T* Addr(unsigned long dwAddr)
		{
			return reinterpret_cast<T*>(Addr<T>(reinterpret_cast<void*>(dwAddr)));
		}
	
		template<typename T>
		inline void SetAddr(T*& var, unsigned long dwAddr)
		{
			var = Addr<T>(dwAddr);
		}

		virtual ~ProcessMemory() {}

	private:
		unsigned long m_dwBase;
		unsigned long m_dwActualBase;
	};


	class HaxerPrivate;

	/**
	 * An instance of Haxer will keep a stack of all code patches made in memory, including code hooks.
	 * The destructor will undo them all.
	 * Create a local Haxer on the stack to do temporary patches.
	 */
	class Haxer
	{
	public:
		Haxer();
		virtual ~Haxer();

		void PatchCode(void* pDst, const void* pSrc, size_t size);
		inline void PatchCode(void* pDst, unsigned char b1, unsigned char b2)
		{
			unsigned char b[] = {b1, b2};
			PatchCode(pDst, b, sizeof(b));
		}
		inline void PatchCode(void* pDst, unsigned char b1, unsigned char b2, unsigned char b3)
		{
			unsigned char b[] = {b1, b2, b3};
			PatchCode(pDst, b, sizeof(b));
		}
		inline void PatchCode(void* pDst, unsigned char b1, unsigned char b2, unsigned char b3, unsigned char b4)
		{
			unsigned char b[] = {b1, b2, b3, b4};
			PatchCode(pDst, b, sizeof(b));
		}
		inline void PatchCode(void* pDst, unsigned char b1, unsigned char b2, unsigned char b3, unsigned char b4, unsigned char b5)
		{
			unsigned char b[] = {b1, b2, b3, b4, b5};
			PatchCode(pDst, b, sizeof(b));
		}
		inline void PatchCode(void* pDst, unsigned char b1, unsigned char b2, unsigned char b3, unsigned char b4, unsigned char b5, unsigned char b6)
		{
			unsigned char b[] = {b1, b2, b3, b4, b5, b6};
			PatchCode(pDst, b, sizeof(b));
		}
		inline void PatchCode(void* pDst, unsigned char b1, unsigned char b2, unsigned char b3, unsigned char b4, unsigned char b5, unsigned char b6, unsigned char b7)
		{
			unsigned char b[] = {b1, b2, b3, b4, b5, b6, b7};
			PatchCode(pDst, b, sizeof(b));
		}

		template<typename T>
		inline void PatchCode(void* pDst, T data)
		{
			PatchCode(pDst, &data, sizeof(T));
		}

		int PatchCodeMulti(void* pStart, void* pEnd, const void* pOldData, const void* pNewData, size_t size);
		template<typename T>
		inline int PatchCodeMulti(void* pStart, void* pEnd, T oldData, T newData)
		{
			return PatchCodeMulti(pStart, pEnd, &oldData, &newData, sizeof(T));
		}

		bool HookCode(void* pDst, void* pHook);
		bool HookCodeDirect(void* pDst, void* pHook, void* pHookDst = nullptr);

	private:
		HaxerPrivate* m_pHaxerPrivate;
	};
}

#endif	// HAXER_H
