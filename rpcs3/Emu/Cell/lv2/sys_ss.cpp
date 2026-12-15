#include "stdafx.h"
#include "sys_ss.h"

#include "sys_process.h"
#include "Emu/IdManager.h"
#include "Emu/VFS.h"
#include "Emu/Cell/timers.hpp"
#include "Emu/Cell/PPUThread.h"
#include "Emu/system_config.h"
#include "util/sysinfo.hpp"
#include "Crypto/aes.h"
#include "Crypto/key_vault.h"
#include "Crypto/sha1.h"

#include <array>
#include <charconv>
#include <chrono>
#include <mutex>
#include <shared_mutex>
#include <unordered_set>

#ifdef _WIN32
#include <Windows.h>
#include <bcrypt.h>
#endif

struct lv2_update_manager
{
	lv2_update_manager() noexcept
	{
		std::string version_str = utils::get_firmware_version();

		// For example, 4.90 should be converted to 0x4900000000000
		std::erase(version_str, '.');
		if (std::from_chars(version_str.data(), version_str.data() + version_str.size(), system_sw_version, 16).ec == std::errc{})
			system_sw_version <<= 40;
		else
			system_sw_version = 0;
	}

	lv2_update_manager(const lv2_update_manager&) = delete;
	lv2_update_manager& operator=(const lv2_update_manager&) = delete;
	~lv2_update_manager() = default;

	u64 system_sw_version;

	std::unordered_map<u32, u8> eeprom_map // offset, value
	{
		// system language
		// *i think* this gives english
		{0x48C18, 0x00},
		{0x48C19, 0x00},
		{0x48C1A, 0x00},
		{0x48C1B, 0x01},
		// system language end

		// vsh target (seems it can be 0xFFFFFFFE, 0xFFFFFFFF, 0x00000001 default: 0x00000000 / vsh sets it to 0x00000000 on boot if it isn't 0x00000000)
		{0x48C1C, 0x00},
		{0x48C1D, 0x00},
		{0x48C1E, 0x00},
		{0x48C1F, 0x00}
		// vsh target end
	};
	mutable std::shared_mutex eeprom_mutex;

	std::unordered_set<u32> malloc_set;
	mutable std::shared_mutex malloc_mutex;

	// return address
	u32 allocate(u32 size)
	{
		std::unique_lock unique_lock(malloc_mutex);

		if (const auto addr = vm::alloc(size, vm::main); addr)
		{
			malloc_set.emplace(addr);
			return addr;
		}

		return 0;
	}

	// return size
	u32 deallocate(u32 addr)
	{
		std::unique_lock unique_lock(malloc_mutex);

		if (malloc_set.count(addr))
		{
			malloc_set.erase(addr);
			return vm::dealloc(addr, vm::main);
		}

		return 0;
	}
};

template<>
void fmt_class_string<sys_ss_rng_error>::format(std::string& out, u64 arg)
{
	format_enum(out, arg, [](auto error)
	{
		switch (error)
		{
		STR_CASE(SYS_SS_RNG_ERROR_INVALID_PKG);
		STR_CASE(SYS_SS_RNG_ERROR_ENOMEM);
		STR_CASE(SYS_SS_RNG_ERROR_EAGAIN);
		STR_CASE(SYS_SS_RNG_ERROR_EFAULT);
		STR_CASE(SYS_SS_RTC_ERROR_UNK);
		}

		return unknown;
	});
}

LOG_CHANNEL(sys_ss);

namespace
{
	bool ss_random_bytes(u8* buffer, u32 size)
	{
#ifdef _WIN32
		return BCryptGenRandom(nullptr, buffer, size, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
#else
		fs::file random{"/dev/urandom"};
		return random && random.read(buffer, size) == size;
#endif
	}
}

error_code sys_ss_random_number_generator(u64 pkg_id, vm::ptr<void> buf, u64 size)
{
	sys_ss.warning("sys_ss_random_number_generator(pkg_id=%u, buf=*0x%x, size=0x%x)", pkg_id, buf, size);

	if (pkg_id != 2)
	{
		if (pkg_id == 1)
		{
			if (!lv2_process::has_process_root_perm())
			{
				return CELL_ENOSYS;
			}

			sys_ss.todo("sys_ss_random_number_generator(): pkg_id=1");
			std::memset(buf.get_ptr(), 0, 0x18);
			return CELL_OK;
		}

		return SYS_SS_RNG_ERROR_INVALID_PKG;
	}

	// TODO
	if (size > 0x10000000)
	{
		return SYS_SS_RNG_ERROR_ENOMEM;
	}

	std::unique_ptr<u8[]> temp(new u8[size]);

	if (!ss_random_bytes(temp.get(), static_cast<u32>(size)))
	{
		fmt::throw_exception("sys_ss_random_number_generator(): Failed to generate pseudo-random numbers");
	}

	std::memcpy(buf.get_ptr(), temp.get(), size);
	return CELL_OK;
}

namespace
{
	// PFDB v3/v4 offsets, checked against LV2 4.93. See PSNserver/docs/XMB.md.
	constexpr u32 pfd_file_size = 0x8000;
	constexpr u32 pfd_table = 0x60;
	constexpr u32 pfd_buckets = 0x78;
	constexpr u32 pfd_record_size = 0x110;
	constexpr u32 pfd_name_size = 0x41;
	constexpr u32 pfd_metadata = 0x50;
	constexpr u32 pfd_digest = 0x90;
	constexpr u32 pfd_logical_size = 0x108;
	constexpr u32 pfd_hash_size = 20;
	constexpr u32 pfd_magic = 0x50464442;
	constexpr u32 pfd_default_capacity = (pfd_file_size - pfd_buckets) / (8 + pfd_record_size + pfd_hash_size);
	constexpr u8 pfd_v4_key[pfd_hash_size] = {
		0x6b, 0x1a, 0xce, 0xa2, 0x46, 0xb7, 0x45, 0xfd, 0x8f, 0x93,
		0x76, 0x3b, 0x92, 0x05, 0x94, 0xcd, 0x53, 0x48, 0x3b, 0x82,
	};
	using pfd_hash = std::array<u8, pfd_hash_size>;

	u64 pfd_read_u64(const u8* bytes)
	{
		be_t<u64> value;
		std::memcpy(&value, bytes, sizeof(value));
		return value;
	}

	void pfd_write_u64(u8* bytes, u64 value)
	{
		const be_t<u64> encoded = value;
		std::memcpy(bytes, &encoded, sizeof(encoded));
	}

	void pfd_crypt(u8* bytes, u32 size, const u8* iv, bool encrypt)
	{
		u8 iv_copy[16];
		std::memcpy(iv_copy, iv, sizeof(iv_copy));
		aes_context aes{};
		if (encrypt)
			aes_setkey_enc(&aes, SC_ISO_SERIES_KEY_1, 128);
		else
			aes_setkey_dec(&aes, SC_ISO_SERIES_KEY_1, 128);
		aes_crypt_cbc(&aes, encrypt ? AES_ENCRYPT : AES_DECRYPT, size, iv_copy, bytes, bytes);
	}

	bool pfd_hash_matches(const u8* stored, const pfd_hash& expected)
	{
		u8 difference = 0;
		for (u32 i = 0; i < expected.size(); i++)
			difference |= stored[i] ^ expected[i];
		return difference == 0;
	}

	struct protected_file_db
	{
		std::array<u8, pfd_file_size> bytes{};
		u32 file_size = pfd_file_size;
		u32 capacity = 0;
		u32 reserved = 0;
		u32 used = 0;
		pfd_hash key{};

		u8* bucket(u32 index) { return bytes.data() + pfd_buckets + index * 8; }
		u8* record(u32 index) { return bucket(capacity) + index * pfd_record_size; }
		u8* signature(u32 index) { return record(reserved) + index * pfd_hash_size; }

		u32 bucket_index(std::string_view name) const
		{
			u64 hash = 0;
			for (u8 c : name)
				hash = hash * 31 + c;
			return static_cast<u32>(hash % capacity);
		}

		void derive_key()
		{
			const u8* seed = bytes.data() + 0x48;
			if (pfd_read_u64(bytes.data() + 8) == 4)
				sha1_hmac(pfd_v4_key, sizeof(pfd_v4_key), seed, key.size(), key.data());
			else
				std::memcpy(key.data(), seed, key.size());
		}

		bool hash_signatures(bool verify)
		{
			std::array<bool, pfd_default_capacity> visited{};
			u32 count = 0;
			for (u32 i = 0; i < capacity; i++)
			{
				sha1_context chain{};
				sha1_hmac_starts(&chain, key.data(), key.size());
				for (u64 index = pfd_read_u64(bucket(i)); index < reserved;)
				{
					if (index >= used || visited[index])
						return false;
					visited[index] = true;
					count++;
					const u8* entry = record(static_cast<u32>(index));
					const auto* name = reinterpret_cast<const char*>(entry + 8);
					const auto* end = static_cast<const char*>(std::memchr(name, 0, pfd_name_size));
					if (!end || end == name || bucket_index(std::string_view(name, end)) != i)
						return false;
					sha1_hmac_update(&chain, entry + 8, pfd_name_size);
					sha1_hmac_update(&chain, entry + pfd_metadata, pfd_record_size - pfd_metadata);
					index = pfd_read_u64(entry);
				}
				pfd_hash hash;
				sha1_hmac_finish(&chain, hash.data());
				if (verify && !pfd_hash_matches(signature(i), hash))
					return false;
				if (!verify)
					std::memcpy(signature(i), hash.data(), hash.size());
			}
			return count == used;
		}

		bool hash_header(bool verify)
		{
			pfd_hash bottom, top;
			sha1_hmac(key.data(), key.size(), signature(0), capacity * pfd_hash_size, bottom.data());
			sha1_hmac(key.data(), key.size(), bytes.data() + pfd_table, pfd_buckets - pfd_table + capacity * 8, top.data());
			if (verify)
				return pfd_hash_matches(bytes.data() + 0x20, bottom) && pfd_hash_matches(bytes.data() + 0x34, top);
			std::memcpy(bytes.data() + 0x20, bottom.data(), bottom.size());
			std::memcpy(bytes.data() + 0x34, top.data(), top.size());
			return true;
		}

		bool load(const fs::file& file, u64 version)
		{
			const u64 size = file.size();
			if (size < pfd_buckets || size > bytes.size() || file.read(bytes.data(), size) != size)
				return false;
			file_size = static_cast<u32>(size);
			const u64 stored_version = pfd_read_u64(bytes.data() + 8);
			if (pfd_read_u64(bytes.data()) != pfd_magic || (stored_version != 3 && stored_version != 4) || (version && version != stored_version))
				return false;
			const u64 stored_capacity = pfd_read_u64(bytes.data() + 0x60);
			const u64 stored_reserved = pfd_read_u64(bytes.data() + 0x68);
			const u64 stored_used = pfd_read_u64(bytes.data() + 0x70);
			if (!stored_capacity || stored_capacity > (size - pfd_buckets) / (8 + pfd_hash_size) || stored_reserved > pfd_default_capacity || stored_used > stored_reserved)
				return false;
			if (pfd_buckets + stored_capacity * (8 + pfd_hash_size) + stored_reserved * pfd_record_size > size)
				return false;
			capacity = static_cast<u32>(stored_capacity);
			reserved = static_cast<u32>(stored_reserved);
			used = static_cast<u32>(stored_used);
			pfd_crypt(bytes.data() + 0x20, 0x40, bytes.data() + 0x10, false);
			derive_key();
			return hash_header(true) && hash_signatures(true);
		}

		bool initialize(u64 version)
		{
			if (!ss_random_bytes(bytes.data() + 0x10, 16) || !ss_random_bytes(bytes.data() + 0x48, pfd_hash_size))
				return false;
			pfd_write_u64(bytes.data(), pfd_magic);
			pfd_write_u64(bytes.data() + 8, version);
			capacity = reserved = pfd_default_capacity;
			pfd_write_u64(bytes.data() + 0x60, capacity);
			pfd_write_u64(bytes.data() + 0x68, reserved);
			for (u32 i = 0; i < capacity; i++)
				pfd_write_u64(bucket(i), reserved);
			derive_key();
			return true;
		}

		bool save(const std::string& path, bool overwrite = true)
		{
			if (!hash_signatures(false))
				return false;
			hash_header(false);
			fs::pending_file pending(path);
			pfd_crypt(bytes.data() + 0x20, 0x40, bytes.data() + 0x10, true);
			return pending.file && pending.file.write(bytes.data(), file_size) == file_size && pending.commit(overwrite);
		}

		u8* find(std::string_view name)
		{
			for (u64 index = pfd_read_u64(bucket(bucket_index(name))); index < reserved;)
			{
				u8* entry = record(static_cast<u32>(index));
				if (name == reinterpret_cast<const char*>(entry + 8))
					return entry;
				index = pfd_read_u64(entry);
			}
			return nullptr;
		}

		void add(std::string_view name)
		{
			u8* head = bucket(bucket_index(name));
			u8* entry = record(used);
			std::memset(entry, 0, pfd_record_size);
			std::memcpy(entry, head, 8);
			std::memcpy(entry + 8, name.data(), name.size());
			pfd_write_u64(head, used++);
			pfd_write_u64(bytes.data() + 0x70, used);
		}
	};

	struct protected_file_db_handles
	{
		struct handle_info
		{
			std::string path;
			bool writable;
		};
		std::mutex mutex;
		std::unordered_map<u32, handle_info> handles;
		u32 next_handle = 1;
	};

	bool pfd_guest_range(u64 address, u8 flags, u32 size)
	{
		return address && address <= u32{umax} - (size - 1) && vm::check_addr(static_cast<u32>(address), flags, size);
	}
}

error_code sys_ss_protected_file_db(u64 op, u32 handle, vm::cptr<char> path, u64 length, u64 arg7, u64 arg8, u64 arg9, u64 arg10)
{
	sys_ss.trace("sys_ss_protected_file_db(op=0x%x)", op);

	constexpr u32 pfd_missing = 0x80010508;
	constexpr u32 pfd_invalid = 0x80010509;
	constexpr u32 pfd_io_error = 0x8001050f;
	constexpr u32 pfd_bad_signature = 0x80010514;
	constexpr u32 pfd_unsupported = 0x8001051d;
	const auto process = idm::get_unlocked<lv2_obj, lv2_process>(id_manager::g_process);
	if (!process || !process->has_root_perm())
		return CELL_ESRCH;

	auto& state = process->local_typemap->get<protected_file_db_handles>();
	std::lock_guard lock(state.mutex);

	if (op == 0x02)
		return state.handles.erase(handle) ? error_code{CELL_OK} : error_code{pfd_invalid};

	const bool opening = op == 0x01 || op == 0x12;
	if (!opening && op != 0x04 && op != 0x07 && op != 0x08 && op != 0x0b && op != 0x0c)
		return pfd_unsupported;
	if (!length || length > (opening ? 0x100 : pfd_name_size - 1) || !pfd_guest_range(path.addr(), vm::page_readable, static_cast<u32>(length + 1)))
		return pfd_invalid;
	const std::string name(path.get_ptr(), static_cast<usz>(length));
	if (path.get_ptr()[length] || name.find('\0') != std::string::npos)
		return pfd_invalid;

	if (opening)
	{
		const u32 flags = op == 0x01 ? 0x42 : static_cast<u32>(arg7);
		const u64 version = op == 0x01 ? 3 : arg8;
		if (!pfd_guest_range(handle, vm::page_writable, 4) || (version != 0 && version != 3 && version != 4))
			return pfd_invalid;
		std::string vfs_path;
		const std::string host_path = vfs::get(name, nullptr, &vfs_path);
		if (host_path.empty() || !vfs_path.ends_with("/PARAM.PFD") || !vfs_path.starts_with("/dev_hdd0/home/"))
			return pfd_invalid;

		const bool create = (flags & 0x40) != 0;
		protected_file_db db;
		if (fs::file file{host_path}; file && file.size())
		{
			if (!db.load(file, version))
				return pfd_bad_signature;
		}
		else
		{
			const bool empty = !!file;
			if (!empty && fs::g_tls_error != fs::error::noent)
				return pfd_io_error;
			if (!create)
				return empty ? pfd_io_error : pfd_missing;
			file.close();
			if (!db.initialize(version ? version : 3) || !db.save(host_path, empty))
				return pfd_io_error;
		}

		while (!state.next_handle || state.handles.contains(state.next_handle))
			state.next_handle++;
		const u32 id = state.next_handle++;
		state.handles.emplace(id, protected_file_db_handles::handle_info{host_path, (flags & 3) == 2});
		*vm::ptr<u32>::make(handle) = id;
		return CELL_OK;
	}

	const auto it = state.handles.find(handle);
	if (it == state.handles.end())
		return pfd_invalid;
	const bool write = op == 0x04 || op == 0x07 || op == 0x0b;
	if (write && !it->second.writable)
		return pfd_io_error;

	const auto& host_path = it->second.path;
	protected_file_db db;
	{
		const fs::file file{host_path};
		if (!file)
			return fs::g_tls_error == fs::error::noent ? pfd_missing : pfd_io_error;
		if (!db.load(file, 0))
			return pfd_bad_signature;
	}
	u8* entry = db.find(name);
	if (op == 0x04)
	{
		if (entry)
			return 0x80010507u;
		if (db.used == db.reserved)
			return 0x80010506u;
		db.add(name);
		return db.save(host_path) ? error_code{CELL_OK} : error_code{pfd_io_error};
	}
	if (!entry)
		return pfd_missing;

	if (op == 0x0b || op == 0x0c)
	{
		if (arg7 >= 6 || !pfd_guest_range(arg8, write ? vm::page_readable : vm::page_writable, pfd_hash_size))
			return pfd_invalid;
		u8* digest = entry + pfd_digest + arg7 * pfd_hash_size;
		u8* guest = vm::ptr<u8>::make(static_cast<u32>(arg8)).get_ptr();
		if (!write)
		{
			std::memcpy(guest, digest, pfd_hash_size);
			return CELL_OK;
		}
		std::memcpy(digest, guest, pfd_hash_size);
	}
	else
	{
		const u8 flags = write ? vm::page_readable : vm::page_writable;
		if (!pfd_guest_range(arg7, vm::page_readable, pfd_hash_size) || !pfd_guest_range(arg8, flags, 16) || !pfd_guest_range(arg9, flags, 16) || (!write && !pfd_guest_range(arg10, vm::page_writable, 8)))
			return pfd_invalid;
		const u8* key = vm::cptr<u8>::make(static_cast<u32>(arg7)).get_ptr();
		u8* first = vm::ptr<u8>::make(static_cast<u32>(arg8)).get_ptr();
		u8* second = vm::ptr<u8>::make(static_cast<u32>(arg9)).get_ptr();
		u8* metadata = entry + pfd_metadata;
		if (!write)
		{
			pfd_crypt(metadata, 0x40, key, false);
			std::memcpy(first, metadata, 16);
			std::memcpy(second, metadata + 16, 16);
			std::memcpy(vm::ptr<u8>::make(static_cast<u32>(arg10)).get_ptr(), entry + pfd_logical_size, 8);
			return CELL_OK;
		}
		pfd_crypt(metadata, 0x40, key, false);
		std::memcpy(metadata, first, 16);
		std::memcpy(metadata + 16, second, 16);
		pfd_crypt(metadata, 0x40, key, true);
		pfd_write_u64(entry + pfd_logical_size, arg10);
	}
	return db.save(host_path) ? error_code{CELL_OK} : error_code{pfd_io_error};
}

error_code sys_ss_access_control_engine(u64 pkg_id, u64 a2, u64 a3)
{
	sys_ss.success("sys_ss_access_control_engine(pkg_id=0x%llx, a2=0x%llx, a3=0x%llx)", pkg_id, a2, a3);

	const auto process = idm::get_unlocked<lv2_obj, lv2_process>(id_manager::g_process);

	const u64 authid = process->self_info.valid ?
		process->self_info.prog_id_hdr.program_authority_id : 0;

	switch (pkg_id)
	{
	case 0x1:
	{
		if (!process->debug_or_root())
		{
			return not_an_error(CELL_ENOSYS);
		}

		if (!a2)
		{
			return CELL_ESRCH;
		}

		ensure(a2 == static_cast<u64>(process_getpid()));
		vm::write64(vm::cast(a3), authid);
		break;
	}
	case 0x2:
	{
		vm::write64(vm::cast(a2), authid);
		break;
	}
	case 0x3:
	{
		if (!process->debug_or_root())
		{
			return CELL_ENOSYS;
		}

		break;
	}
	default:
	{
		return 0x8001051du;
	}
	}

	return CELL_OK;
}

error_code sys_ss_get_console_id(vm::ptr<u8> buf)
{
	sys_ss.notice("sys_ss_get_console_id(buf=*0x%x)", buf);

	return sys_ss_appliance_info_manager(0x19003, buf);
}

error_code sys_ss_get_open_psid(vm::ptr<CellSsOpenPSID> psid)
{
	sys_ss.notice("sys_ss_get_open_psid(psid=*0x%x)", psid);

	const u128 configured_psid = g_cfg.sys.console_psid.get();

	psid->high = static_cast<u64>(configured_psid >> 64);
	psid->low = static_cast<u64>(configured_psid);

	return CELL_OK;
}

error_code sys_ss_appliance_info_manager(u32 code, vm::ptr<u8> buffer)
{
	sys_ss.notice("sys_ss_appliance_info_manager(code=0x%x, buffer=*0x%x)", code, buffer);

	if (!lv2_process::has_process_root_perm())
		return CELL_ENOSYS;

	if (!buffer)
		return CELL_EFAULT;

	switch (code)
	{
	case 0x19002:
	{
		// AIM_get_device_type
		constexpr u8 product_code[] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x89 };
		std::memcpy(buffer.get_ptr(), product_code, 16);
		if (g_cfg.core.debug_console_mode)
			buffer[15] = 0x81; // DECR
		break;
	}
	case 0x19003:
	{
		// AIM_get_device_id
		constexpr u8 idps[] = { 0x00, 0x00, 0x00, 0x01, 0x00, 0x89, 0x00, 0x0B, 0x14, 0x00, 0xEF, 0xDD, 0xCA, 0x25, 0x52, 0x66 };
		std::memcpy(buffer.get_ptr(), idps, 16);
		if (g_cfg.core.debug_console_mode)
		{
			buffer[5] = 0x81; // DECR
			buffer[7] = 0x09; // DECR-1400
		}
		break;
	}
	case 0x19004:
	{
		// AIM_get_ps_code
		constexpr u8 pscode[] = { 0x00, 0x01, 0x00, 0x85, 0x00, 0x07, 0x00, 0x04 };
		std::memcpy(buffer.get_ptr(), pscode, 8);
		break;
	}
	case 0x19005:
	{
		// AIM_get_open_ps_id
		const be_t<u128> psid = g_cfg.sys.console_psid.get();
		std::memcpy(buffer.get_ptr(), &psid, 16);
		break;
	}
	case 0x19006:
	{
		// qa values (dex only) ??
		[[fallthrough]];
	}
	default:
	{
		sys_ss.todo("sys_ss_appliance_info_manager(code=0x%x, buffer=*0x%x)", code, buffer);
		break;
	}
	}

	return CELL_OK;
}

error_code sys_ss_get_cache_of_product_mode(vm::ptr<u8> ptr)
{
	sys_ss.todo("sys_ss_get_cache_of_product_mode(ptr=*0x%x)", ptr);

	if (!ptr)
	{
		return CELL_EINVAL;
	}
	// 0xff Happens when hypervisor call returns an error
	// 0 - disabled
	// 1 - enabled

	// except something segfaults when using 0, so error it is!
	*ptr = 0xFF;

	return CELL_OK;
}

error_code sys_ss_secure_rtc(u64 cmd, u64 a2, u64 a3, u64 a4)
{
	sys_ss.todo("sys_ss_secure_rtc(cmd=0x%llx, a2=0x%x, a3=0x%llx, a4=0x%llx)", cmd, a2, a3, a4);
	if (cmd == 0x3001)
	{
		if (a3 != 0x20)
			return 0x80010500; // bad packet id

		return CELL_OK;
	}
	else if (cmd == 0x3002)
	{
		// Get time
		if (a2 > 1)
			return 0x80010500; // bad packet id

		// cellRtcGetCurrentSecureTick adds this count of seconds to 2000-01-01 UTC.
		using namespace std::chrono;
		constexpr auto rtc_epoch = sys_days{year{2000}/January/1};
		const auto elapsed = floor<seconds>(system_clock::now() - rtc_epoch);
		vm::write64(::narrow<u32>(a3), static_cast<u64>(std::max<s64>(elapsed.count(), 0)));
		// a4 is a pointer to status, non 0 on error
		vm::write64(::narrow<u32>(a4), 0);
		return CELL_OK;
	}
	else if (cmd == 0x3003)
	{
		return CELL_OK;
	}

	return 0x80010500; // bad packet id
}

error_code sys_ss_get_cache_of_flash_ext_flag(vm::ptr<u64> flag)
{
	sys_ss.todo("sys_ss_get_cache_of_flash_ext_flag(flag=*0x%x)", flag);

	if (!flag)
	{
		return CELL_EFAULT;
	}

	*flag = 0xFE; // nand vs nor from lsb

	return CELL_OK;
}

error_code sys_ss_get_boot_device(vm::ptr<u64> dev)
{
	sys_ss.todo("sys_ss_get_boot_device(dev=*0x%x)", dev);

	if (!dev)
	{
		return CELL_EINVAL;
	}

	*dev = 0x190;

	return CELL_OK;
}

error_code sys_ss_update_manager(ppu_thread& ppu, u64 pkg_id, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5, u64 a6)
{
	sys_ss.notice("sys_ss_update_manager(pkg=0x%x, a1=0x%x, a2=0x%x, a3=0x%x, a4=0x%x, a5=0x%x, a6=0x%x)", pkg_id, a1, a2, a3, a4, a5, a6);

	if (!lv2_process::has_process_root_perm())
		return CELL_ENOSYS;

	auto& update_manager = g_fxo->get<lv2_update_manager>();

	switch (pkg_id)
	{
	case 0x6001:
	{
		// update package async
		break;
	}
	case 0x6002:
	{
		// inspect package async
		break;
	}
	case 0x6003:
	{
		// get installed package info
		[[maybe_unused]] const auto type = ::narrow<u32>(a1);
		const auto info_ptr = ::narrow<u32>(a2);

		if (!info_ptr)
			return CELL_EFAULT;

		vm::write64(info_ptr, update_manager.system_sw_version);

		break;
	}
	case 0x6004:
	{
		// get fix instruction
		break;
	}
	case 0x6005:
	{
		// extract package async
		break;
	}
	case 0x6006:
	{
		// get extract package
		break;
	}
	case 0x6007:
	{
		// get flash initialized
		break;
	}
	case 0x6008:
	{
		// set flash initialized
		break;
	}
	case 0x6009:
	{
		// get seed token
		break;
	}
	case 0x600A:
	{
		// set seed token
		break;
	}
	case 0x600B:
	{
		ppu.state += cpu_flag::wait;

		// read eeprom
		const auto offset = ::narrow<u32>(a1);
		const auto value_ptr = ::narrow<u32>(a2);

		if (!value_ptr)
		{
			return CELL_EFAULT;
		}

		u8 value_out = 0xFF; // 0xFF if not set
		{
			std::shared_lock shared_lock(update_manager.eeprom_mutex);

			if (const auto iterator = update_manager.eeprom_map.find(offset); iterator != update_manager.eeprom_map.end())
			{
				value_out = iterator->second;
			}
		}

		static_cast<void>(ppu.test_stopped());
		vm::write8(value_ptr, value_out);
		break;
	}
	case 0x600C:
	{
		// write eeprom
		const auto offset = ::narrow<u32>(a1);
		const auto value = ::narrow<u8>(a2);

		ppu.state += cpu_flag::wait;
		std::unique_lock unique_lock(update_manager.eeprom_mutex);

		if (value != 0xFF)
			update_manager.eeprom_map[offset] = value;
		else
			update_manager.eeprom_map.erase(offset); // 0xFF: unset

		break;
	}
	case 0x600D:
	{
		// get async status
		break;
	}
	case 0x600E:
	{
		// allocate buffer
		const auto size = ::narrow<u32>(a1);
		const auto addr_ptr = ::narrow<u32>(a2);

		if (!addr_ptr)
			return CELL_EFAULT;

		ppu.state += cpu_flag::wait;
		const auto addr = update_manager.allocate(size);
		static_cast<void>(ppu.test_stopped());

		if (!addr)
			return CELL_ENOMEM;

		vm::write32(addr_ptr, addr);

		break;
	}
	case 0x600F:
	{
		// release buffer
		const auto addr = ::narrow<u32>(a1);

		ppu.state += cpu_flag::wait;
		if (!update_manager.deallocate(addr))
			return CELL_ENOMEM;

		break;
	}
	case 0x6010:
	{
		// check integrity
		break;
	}
	case 0x6011:
	{
		// get applicable version
		const auto addr_ptr = ::narrow<u32>(a2);

		if (!addr_ptr)
			return CELL_EFAULT;

		vm::write64(addr_ptr, 0x30040ULL << 32); // 3.40

		break;
	}
	case 0x6012:
	{
		// allocate buffer from memory container
		[[maybe_unused]] const auto mem_ct = ::narrow<u32>(a1);
		const auto size = ::narrow<u32>(a2);
		const auto addr_ptr = ::narrow<u32>(a3);

		if (!addr_ptr)
			return CELL_EFAULT;

		ppu.state += cpu_flag::wait;
		const auto addr = update_manager.allocate(size);
		static_cast<void>(ppu.test_stopped());

		if (!addr)
			return CELL_ENOMEM;

		vm::write32(addr_ptr, addr);

		break;
	}
	case 0x6013:
	{
		// unknown
		break;
	}
	default:
	{
		sys_ss.error("sys_ss_update_manager(): invalid packet id 0x%x ", pkg_id);
		return CELL_EINVAL;
	}
	}

	return CELL_OK;
}

error_code sys_ss_sec_hw_framework(ppu_thread& ppu, u64 pkg_id, u64 a1)
{
	sys_ss.todo("sys_ss_sec_hw_framework(pkg=0x%llx, a1=0x%llx)", pkg_id, a1);
	sys_ss.todo("Callstack:\n%s", ppu.dump_callstack());

	switch (pkg_id)
	{
	case 0x5004: return CELL_OK;
	case 0x5007:
	{
		sys_ss.todo("sys_ss_sec_hw_framework(0x5007): input: %s", std::span<u8>(ppu._sudo<u8>(a1), 0x18));
		return CELL_OK;
	}
	default: break;
	}

	return 0x8001051D;
}

error_code sys_ss_virtual_trm_manager(u64 pkg_id, u64 a1, u64 a2, u64 a3, u64 a4)
{
	sys_ss.todo("sys_ss_virtual_trm_manager(pkg=0x%llx, a1=0x%llx, a2=0x%llx, a3=0x%llx, a4=0x%llx)", pkg_id, a1, a2, a3, a4);

	return CELL_OK;
}

error_code sys_ss_individual_info_manager(u64 pkg_id, u64 a2, vm::ptr<u64> out_size, u64 a4, u64 a5, u64 a6)
{
	sys_ss.todo("sys_ss_individual_info_manager(pkg=0x%llx, a2=0x%llx, out_size=*0x%llx, a4=0x%llx, a5=0x%llx, a6=0x%llx)", pkg_id, a2, out_size, a4, a5, a6);

	switch (pkg_id)
	{
	// Read EID
	case 0x17002:
	{
		// TODO
		vm::write<u64>(static_cast<u32>(a5), a4); // Write back size of buffer
		break;
	}
	// Get EID size
	case 0x17001: *out_size = 0x100; break;
	default: break;
	}

	return CELL_OK;
}

error_code sys_npdrm_check_ekc(ppu_thread& ppu, u32 arg_1, vm::ptr<void> some_struct)
{
	sys_ss.warning("sys_npdrm_regist_ekc(arg_1=0x%X, some_struct=0x%x)", arg_1, some_struct);
	return not_an_error(1);
}

error_code sys_npdrm_regist_ekc(ppu_thread& ppu)
{
	sys_ss.warning("sys_npdrm_regist_ekc()");
	return not_an_error(CELL_EINVAL);
}
