#pragma once

#include <util/types.hpp>
#include "../RSXThread.h"

namespace rsx
{
	class eng_lock
	{
		rsx::thread* pthr;
		bool locked = false;

	public:
		eng_lock(rsx::thread* target)
			:pthr(target)
		{
			if (pthr->is_current_thread())
				pthr = nullptr;

			lock();
		}

		eng_lock(const eng_lock&) = delete;
		eng_lock& operator=(const eng_lock&) = delete;

		~eng_lock()
		{
			unlock();
		}

		void lock()
		{
			if (pthr && !locked)
			{
				pthr->pause();
				locked = true;
			}
		}

		void unlock()
		{
			if (locked)
			{
				pthr->unpause();
				locked = false;
			}
		}
	};
}
