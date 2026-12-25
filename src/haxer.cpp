#include "targetver.h"

#define WIN32_LEAN_AND_MEAN             // Exclude rarely-used stuff from Windows headers
#include <windows.h>
#include <memory>
#include <process.h>
#include <list>
#include "haxer.h"



namespace hax
{
	NAKED_FUNC(Stub) {}
	FUNCPTR fpStub = Stub;

	inline static bool OP_EQ(const unsigned char* p, unsigned char a)					{ return p[0] == a; }
	inline static bool OP_EQ(const unsigned char* p, unsigned char a, unsigned char b)	{ return p[0] == a && p[1] == b; }


	namespace obj
	{
		const void* GetVirtualMethod(const void* pObject, unsigned long dwIndex)
		{
			return PTR_AT<const void*>(pObject, 0, dwIndex * sizeof(const void*));
		}

		void DeleteVirtualObject(void* pObject)
		{
			const void* dtor = GetVirtualMethod(pObject, 0);
			bool freeMem = true;
			reinterpret_cast<void (__thiscall *)(void*, bool)>(dtor)(pObject, freeMem);
		}
	}


	ProcessMemory::ProcessMemory(unsigned long dwBase)
	{
		m_dwBase = dwBase;
		m_dwActualBase = reinterpret_cast<unsigned long>(::GetModuleHandle(nullptr));
	}


	class HaxerPrivate
	{
	public:
		class Patch
		{
		public:
			Patch(void* dst, const void* src, size_t size, HANDLE hProcess);
			~Patch();

		private:
			void* m_dst;
			unsigned char* m_orig;
			size_t m_size;
			HANDLE m_hProcess;
		};

		HaxerPrivate();
		~HaxerPrivate();

		template<typename T>
		inline void PatchCode(void* pDst, T data)
		{
			PatchCode(pDst, &data, sizeof(T));
		}

		void PatchCode(void* pDst, const void* pSrc, size_t size);
		void RestoreState(std::list<std::unique_ptr<Patch>>::iterator state);
		bool IsDirectCallOrJump(const unsigned char* pDst);
		bool IsIndirectCallOrJump(const unsigned char* pDst);
		void PatchCodeHook(unsigned char* pDst, const unsigned char* pSrc);
		bool HookCodeBefore(unsigned char* pDst, const unsigned char* pSrc, unsigned char* pHookDst);

		int PatchCodeMulti(void* pStart, void* pEnd, const void* pOldData, const void* pNewData, size_t size);
		bool HookCode(void* pDst, void* pHook);
		bool HookCodeDirect(void* pDst, void* pHook, void* pHookDst = nullptr);

	private:
		HANDLE m_hProcess;
		std::list<std::unique_ptr<Patch>> m_patches;
	};

	// Patch remembers the old memory contents so it can be restored
	HaxerPrivate::Patch::Patch(void* dst, const void* src, size_t size, HANDLE hProcess)
		: m_dst(dst), m_size(size), m_hProcess(hProcess)
	{
		m_orig = new unsigned char[m_size];
		memcpy(m_orig, m_dst, m_size);

		unsigned long oldprotect = 0;
		::VirtualProtectEx(m_hProcess, m_dst, m_size, PAGE_EXECUTE_READWRITE, &oldprotect);
		memcpy(m_dst, src, m_size);
		::FlushInstructionCache(m_hProcess, m_dst, m_size);
	}

	HaxerPrivate::Patch::~Patch()
	{
		memcpy(m_dst, m_orig, m_size);
		::FlushInstructionCache(m_hProcess, m_dst, m_size);
		delete m_orig;
	}



	HaxerPrivate::HaxerPrivate()
	{
		m_hProcess = ::GetCurrentProcess();
	}

	HaxerPrivate::~HaxerPrivate()
	{
		RestoreState(m_patches.end());
	}

	void HaxerPrivate::RestoreState(std::list<std::unique_ptr<Patch>>::iterator state)
	{
		m_patches.erase(m_patches.begin(), state);
	}

	void HaxerPrivate::PatchCode(void* pDst, const void* pSrc, size_t size)
	{
		if (pDst && pSrc && size)
		{
			m_patches.push_front(std::unique_ptr<Patch>(new Patch(pDst, pSrc, size, m_hProcess)));
		}
	}

	int HaxerPrivate::PatchCodeMulti(void* pStart, void* pEnd, const void* pOldData, const void* pNewData, size_t size)
	{
		int count = 0;
		for (unsigned char* p = static_cast<unsigned char*>(pStart); p < static_cast<unsigned char*>(pEnd); p++)
		{
			if (memcmp(p, pOldData, size) == 0)
			{
				PatchCode(p, pNewData, size);
				count++;
			}
		}
		return count;
	}

	bool HaxerPrivate::IsDirectCallOrJump(const unsigned char* pDst)
	{
		return OP_EQ(pDst, JMP_rel32) || OP_EQ(pDst, CALL_rel32);
	}

	bool HaxerPrivate::IsIndirectCallOrJump(const unsigned char* pDst)
	{
		return OP_EQ(pDst, JMP_m32) || OP_EQ(pDst, CALL_m32);
	}

	void HaxerPrivate::PatchCodeHook(unsigned char* pDst, const unsigned char* pSrc)
	{
		unsigned char code[6];
		bool jmp;
		size_t size;
		if (OP_EQ(pDst, JMP_m32))
		{
			jmp = true;
			code[5] = NOP;
			size = 6;
		}
		else if (OP_EQ(pDst, CALL_m32))
		{
			jmp = false;
			code[5] = NOP;
			size = 6;
		}
		else
		{
			jmp = OP_EQ(pDst, JMP_rel32);
			size = 5;
		}
		code[0] = jmp ? JMP_rel32 : CALL_rel32;
		SET_VALUE_AT(code, 1, pSrc - (pDst + 5));
		PatchCode(pDst, code, size);
	}

	bool HaxerPrivate::HookCodeBefore(unsigned char* pDst, const unsigned char* pHook, unsigned char* pHookDst)
	{
		// if pHookDst is 0 just call our function, not the original
		if (pHookDst)
		{
			if (IsDirectCallOrJump(pDst))
			{
				unsigned char* pOriginal = pDst + 5 + DWORD_AT(pDst + 1);
				if (OP_EQ(pHookDst, PUSH_imm32))
				{
					PatchCode(pHookDst + 1, pOriginal);
				}
				else
				{
					PatchCodeHook(pHookDst, pOriginal);
				}
			}
			else if (IsIndirectCallOrJump(pDst))
			{
				if (OP_EQ(pHookDst, PUSH_imm32))
				{
					return false;
				}
				PatchCode(pHookDst + 2, PTR_AT(pDst, 2));
			}
			else
			{
				return false;
			}
		}
		PatchCodeHook(pDst, pHook);
		return true;
	}

	bool HaxerPrivate::HookCode(void* dst, void* hook)
	{
		unsigned char* pDst = static_cast<unsigned char*>(dst);
		unsigned char* pHook = static_cast<unsigned char*>(hook);
		if (!pDst || !pHook || pDst == pHook)
		{
			return false;
		}

		if (OP_EQ(pHook + 9, RET))
		{
			// just call our function, not the original
			if (!IsDirectCallOrJump(pDst) && !IsIndirectCallOrJump(pDst))
			{
				return false;
			}
			PatchCodeHook(pDst, pHook);
		}
		else if (OP_EQ(pHook, PUSH_imm32))
		{
			if (!HookCodeBefore(pDst, pHook, pHook))
			{
				return false;
			}
		}
		else if (OP_EQ(pHook, CALL_m32))
		{
			// First call original (can't have args on stack), then the callback (won't work with jmp)
			if (OP_EQ(pDst, CALL_rel32) || OP_EQ(pDst, CALL_m32))
			{
				if (!HookCodeBefore(pDst, pHook, pHook))
				{
					return false;
				}
			}
			else
			{
				return false;
			}
		}
		else if (OP_EQ(pHook, PUSH_eax))
		{
			// First call original, then the callback (won't work with jmp)
			if (OP_EQ(pDst, CALL_rel32))
			{
				unsigned char* pOriginal = pDst + 5 + DWORD_AT(pDst + 1);
				PatchCodeHook(pHook + 15, pOriginal);
				PatchCode(pHook + 31, pDst + 5);
				PatchCodeHook(pDst, pHook);
			}
			else if (OP_EQ(pDst, CALL_m32))
			{
				PatchCode(pHook + 17, PTR_AT(pDst, 2));
				PatchCode(pHook + 31, pDst + 6);
				PatchCodeHook(pDst, pHook);
			}
			else
			{
				return false;
			}
		}
		else
		{
			return false;
		}

		return true;
	}

	bool HaxerPrivate::HookCodeDirect(void* pDst, void* pHook, void* pHookDst)
	{
		if (!pDst || !pHook)
		{
			return false;
		}
		if (pDst == pHook)
		{
			return false;
		}
		if (!HookCodeBefore(static_cast<unsigned char*>(pDst), static_cast<unsigned char*>(pHook), static_cast<unsigned char*>(pHookDst)))
		{
			return false;
		}

		return true;
	}



	Haxer::Haxer()
	{
		m_pHaxerPrivate = new HaxerPrivate();
	}

	Haxer::~Haxer()
	{
		delete m_pHaxerPrivate;
	}

	void Haxer::PatchCode(void* pDst, const void* pSrc, size_t size)
	{
		m_pHaxerPrivate->PatchCode(pDst, pSrc, size);
	}

	int Haxer::PatchCodeMulti(void* pStart, void* pEnd, const void* pOldData, const void* pNewData, size_t size)
	{
		return m_pHaxerPrivate->PatchCodeMulti(pStart, pEnd, pOldData, pNewData, size);
	}

	bool Haxer::HookCode(void* pDst, void* pHook)
	{
		return m_pHaxerPrivate->HookCode(pDst, pHook);
	}

	bool Haxer::HookCodeDirect(void* pDst, void* pHook, void* pHookDst)
	{
		return m_pHaxerPrivate->HookCodeDirect(pDst, pHook, pHookDst);
	}
}
