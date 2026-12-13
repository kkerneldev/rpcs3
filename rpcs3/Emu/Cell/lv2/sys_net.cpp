#include "stdafx.h"
#include "sys_net.h"

#include "Emu/IdManager.h"
#include "Emu/Cell/PPUThread.h"
#include "Utilities/Thread.h"

#include "sys_sync.h"
#include "sys_event.h"

#ifdef _WIN32
#include <winsock2.h>
#include <WS2tcpip.h>
#else
#ifdef __clang__
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wold-style-cast"
#endif
#include <sys/time.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <poll.h>
#ifdef __clang__
#pragma GCC diagnostic pop
#endif
#endif

#include "Emu/NP/np_handler.h"
#include "Emu/Cell/Modules/cellNetCtl.h"
#include "Emu/NP/np_helpers.h"
#include "Emu/Cell/timers.hpp"
#include "Emu/system_config.h"
#include <shared_mutex>

#include "sys_net/network_context.h"
#include "sys_net/lv2_socket.h"
#include "sys_net/lv2_socket_native.h"
#include "sys_net/lv2_socket_raw.h"
#include "sys_net/lv2_socket_p2p.h"
#include "sys_net/lv2_socket_p2ps.h"
#include "sys_net/sys_net_helpers.h"

LOG_CHANNEL(sys_net);
LOG_CHANNEL(sys_net_dump);

template <>
void fmt_class_string<sys_net_error>::format(std::string& out, u64 arg)
{
	format_enum(out, arg, [](auto error)
		{
			switch (static_cast<s32>(error))
			{
#define SYS_NET_ERROR_CASE(x) \
	case -x: return "-" #x;   \
	case x:                   \
		return #x
				SYS_NET_ERROR_CASE(SYS_NET_ENOENT);
				SYS_NET_ERROR_CASE(SYS_NET_EINTR);
				SYS_NET_ERROR_CASE(SYS_NET_EBADF);
				SYS_NET_ERROR_CASE(SYS_NET_ENOMEM);
				SYS_NET_ERROR_CASE(SYS_NET_EACCES);
				SYS_NET_ERROR_CASE(SYS_NET_EFAULT);
				SYS_NET_ERROR_CASE(SYS_NET_EBUSY);
				SYS_NET_ERROR_CASE(SYS_NET_EINVAL);
				SYS_NET_ERROR_CASE(SYS_NET_EMFILE);
				SYS_NET_ERROR_CASE(SYS_NET_ENOSPC);
				SYS_NET_ERROR_CASE(SYS_NET_EPIPE);
				SYS_NET_ERROR_CASE(SYS_NET_EAGAIN);
				static_assert(SYS_NET_EWOULDBLOCK == SYS_NET_EAGAIN);
				SYS_NET_ERROR_CASE(SYS_NET_EINPROGRESS);
				SYS_NET_ERROR_CASE(SYS_NET_EALREADY);
				SYS_NET_ERROR_CASE(SYS_NET_EDESTADDRREQ);
				SYS_NET_ERROR_CASE(SYS_NET_EMSGSIZE);
				SYS_NET_ERROR_CASE(SYS_NET_EPROTOTYPE);
				SYS_NET_ERROR_CASE(SYS_NET_ENOPROTOOPT);
				SYS_NET_ERROR_CASE(SYS_NET_EPROTONOSUPPORT);
				SYS_NET_ERROR_CASE(SYS_NET_EOPNOTSUPP);
				SYS_NET_ERROR_CASE(SYS_NET_EPFNOSUPPORT);
				SYS_NET_ERROR_CASE(SYS_NET_EAFNOSUPPORT);
				SYS_NET_ERROR_CASE(SYS_NET_EADDRINUSE);
				SYS_NET_ERROR_CASE(SYS_NET_EADDRNOTAVAIL);
				SYS_NET_ERROR_CASE(SYS_NET_ENETDOWN);
				SYS_NET_ERROR_CASE(SYS_NET_ENETUNREACH);
				SYS_NET_ERROR_CASE(SYS_NET_ECONNABORTED);
				SYS_NET_ERROR_CASE(SYS_NET_ECONNRESET);
				SYS_NET_ERROR_CASE(SYS_NET_ENOBUFS);
				SYS_NET_ERROR_CASE(SYS_NET_EISCONN);
				SYS_NET_ERROR_CASE(SYS_NET_ENOTCONN);
				SYS_NET_ERROR_CASE(SYS_NET_ESHUTDOWN);
				SYS_NET_ERROR_CASE(SYS_NET_ETOOMANYREFS);
				SYS_NET_ERROR_CASE(SYS_NET_ETIMEDOUT);
				SYS_NET_ERROR_CASE(SYS_NET_ECONNREFUSED);
				SYS_NET_ERROR_CASE(SYS_NET_EHOSTDOWN);
				SYS_NET_ERROR_CASE(SYS_NET_EHOSTUNREACH);
#undef SYS_NET_ERROR_CASE
			}

			return unknown;
		});
}

template <>
void fmt_class_string<lv2_socket_type>::format(std::string& out, u64 arg)
{
	format_enum(out, arg, [](auto value)
		{
			switch (value)
			{
			case SYS_NET_SOCK_STREAM: return "STREAM";
			case SYS_NET_SOCK_DGRAM: return "DGRAM";
			case SYS_NET_SOCK_RAW: return "RAW";
			case SYS_NET_SOCK_DGRAM_P2P: return "DGRAM-P2P";
			case SYS_NET_SOCK_STREAM_P2P: return "STREAM-P2P";
			}

			return unknown;
		});
}

template <>
void fmt_class_string<lv2_socket_family>::format(std::string& out, u64 arg)
{
	format_enum(out, arg, [](auto value)
		{
			switch (value)
			{
			case SYS_NET_AF_UNSPEC: return "UNSPEC";
			case SYS_NET_AF_LOCAL: return "LOCAL";
			case SYS_NET_AF_INET: return "INET";
			case SYS_NET_AF_INET6: return "INET6";
			}

			return unknown;
		});
}

template <>
void fmt_class_string<lv2_ip_protocol>::format(std::string& out, u64 arg)
{
	format_enum(out, arg, [](auto value)
		{
			switch (value)
			{
			case SYS_NET_IPPROTO_IP: return "IPPROTO_IP";
			case SYS_NET_IPPROTO_ICMP: return "IPPROTO_ICMP";
			case SYS_NET_IPPROTO_IGMP: return "IPPROTO_IGMP";
			case SYS_NET_IPPROTO_TCP: return "IPPROTO_TCP";
			case SYS_NET_IPPROTO_UDP: return "IPPROTO_UDP";
			case SYS_NET_IPPROTO_ICMPV6: return "IPPROTO_ICMPV6";
			}

			return unknown;
		});
}

template <>
void fmt_class_string<lv2_tcp_option>::format(std::string& out, u64 arg)
{
	format_enum(out, arg, [](auto value)
		{
			switch (value)
			{
			case SYS_NET_TCP_NODELAY: return "TCP_NODELAY";
			case SYS_NET_TCP_MAXSEG: return "TCP_MAXSEG";
			case SYS_NET_TCP_MSS_TO_ADVERTISE: return "TCP_MSS_TO_ADVERTISE";
			}

			return unknown;
		});
}

template <>
void fmt_class_string<lv2_socket_option>::format(std::string& out, u64 arg)
{
	format_enum(out, arg, [](auto value)
		{
			switch (value)
			{
			case SYS_NET_SO_SNDBUF: return "SO_SNDBUF";
			case SYS_NET_SO_RCVBUF: return "SO_RCVBUF";
			case SYS_NET_SO_SNDLOWAT: return "SO_SNDLOWAT";
			case SYS_NET_SO_RCVLOWAT: return "SO_RCVLOWAT";
			case SYS_NET_SO_SNDTIMEO: return "SO_SNDTIMEO";
			case SYS_NET_SO_RCVTIMEO: return "SO_RCVTIMEO";
			case SYS_NET_SO_ERROR: return "SO_ERROR";
			case SYS_NET_SO_TYPE: return "SO_TYPE";
			case SYS_NET_SO_NBIO: return "SO_NBIO";
			case SYS_NET_SO_TPPOLICY: return "SO_TPPOLICY";
			case SYS_NET_SO_REUSEADDR: return "SO_REUSEADDR";
			case SYS_NET_SO_KEEPALIVE: return "SO_KEEPALIVE";
			case SYS_NET_SO_BROADCAST: return "SO_BROADCAST";
			case SYS_NET_SO_LINGER: return "SO_LINGER";
			case SYS_NET_SO_OOBINLINE: return "SO_OOBINLINE";
			case SYS_NET_SO_REUSEPORT: return "SO_REUSEPORT";
			case SYS_NET_SO_ONESBCAST: return "SO_ONESBCAST";
			case SYS_NET_SO_USECRYPTO: return "SO_USECRYPTO";
			case SYS_NET_SO_USESIGNATURE: return "SO_USESIGNATURE";
			case SYS_NET_SOL_SOCKET: return "SOL_SOCKET";
			}

			return unknown;
		});
}

template <>
void fmt_class_string<lv2_ip_option>::format(std::string& out, u64 arg)
{
	format_enum(out, arg, [](auto value)
		{
			switch (value)
			{
			case SYS_NET_IP_HDRINCL: return "IP_HDRINCL";
			case SYS_NET_IP_TOS: return "IP_TOS";
			case SYS_NET_IP_TTL: return "IP_TTL";
			case SYS_NET_IP_MULTICAST_IF: return "IP_MULTICAST_IF";
			case SYS_NET_IP_MULTICAST_TTL: return "IP_MULTICAST_TTL";
			case SYS_NET_IP_MULTICAST_LOOP: return "IP_MULTICAST_LOOP";
			case SYS_NET_IP_ADD_MEMBERSHIP: return "IP_ADD_MEMBERSHIP";
			case SYS_NET_IP_DROP_MEMBERSHIP: return "IP_DROP_MEMBERSHIP";
			case SYS_NET_IP_TTLCHK: return "IP_TTLCHK";
			case SYS_NET_IP_MAXTTL: return "IP_MAXTTL";
			case SYS_NET_IP_DONTFRAG: return "IP_DONTFRAG";
			}

			return unknown;
		});
}

template <>
void fmt_class_string<struct in_addr>::format(std::string& out, u64 arg)
{
	const u8* data = reinterpret_cast<const u8*>(&get_object(arg));

	fmt::append(out, "%u.%u.%u.%u", data[0], data[1], data[2], data[3]);
}

template <>
void fmt_class_string<sys_net_sockinfo_t>::format(std::string& out, u64 arg)
{
	const auto& info = get_object(arg);

	fmt::append(out, "{ s=%d, proto=%s, recv_queue_length=%d, send_queue_length=%d, local=%s:%d, remote=%s:%d, state=%d }",
		info.s, static_cast<lv2_ip_protocol>(info.proto.value()), info.recv_queue_length, info.send_queue_length,
		np::ip_to_string(std::bit_cast<u32>(info.local_adr._s_addr)), info.local_port,
		np::ip_to_string(std::bit_cast<u32>(info.remote_adr._s_addr)), info.remote_port,
		info.state);
}

lv2_socket::lv2_socket(utils::serial& ar, lv2_socket_type _type)
	: family(ar)
	, type(_type)
	, protocol(ar)
	, so_nbio(ar)
	, so_error(ar)
	, so_tcp_maxseg(ar)
#ifdef _WIN32
	, so_reuseaddr(ar)
	, so_reuseport(ar)
{
#else
{
	// Try to match structure between different platforms
	ar.pos += 8;
#endif

	[[maybe_unused]] const s32 version = GET_SERIALIZATION_VERSION(lv2_net);

	ar(so_rcvtimeo, so_sendtimeo);

	lv2_id = idm::last_id<lv2_socket>();

	ar(last_bound_addr);
}

std::function<void(void*)> lv2_socket::load(utils::serial& ar)
{
	const lv2_socket_type type{ar};

	shared_ptr<lv2_socket> sock_lv2;

	switch (type)
	{
	case SYS_NET_SOCK_STREAM:
	case SYS_NET_SOCK_DGRAM:
	{
		auto lv2_native = make_shared<lv2_socket_native>(ar, type);
		ensure(lv2_native->create_socket() >= 0);
		sock_lv2 = std::move(lv2_native);
		break;
	}
	case SYS_NET_SOCK_RAW: sock_lv2 = make_shared<lv2_socket_raw>(ar, type); break;
	case SYS_NET_SOCK_DGRAM_P2P: sock_lv2 = make_shared<lv2_socket_p2p>(ar, type); break;
	case SYS_NET_SOCK_STREAM_P2P: sock_lv2 = make_shared<lv2_socket_p2ps>(ar, type); break;
	}

	if (std::memcmp(&sock_lv2->last_bound_addr, std::array<u8, 16>{}.data(), 16))
	{
		// NOTE: It is allowed fail
		sock_lv2->bind(sock_lv2->last_bound_addr);
	}

	return [ptr = sock_lv2](void* storage) { *static_cast<atomic_ptr<lv2_socket>*>(storage) = ptr; };;
}

void lv2_socket::save(utils::serial& ar, bool save_only_this_class)
{
	USING_SERIALIZATION_VERSION(lv2_net);

	if (save_only_this_class)
	{
		ar(family, protocol, so_nbio, so_error, so_tcp_maxseg);
#ifdef _WIN32
		ar(so_reuseaddr, so_reuseport);
#else
		ar(std::array<char, 8>{});
#endif
		ar(so_rcvtimeo, so_sendtimeo);
		ar(last_bound_addr);
		return;
	}

	ar(type);

	switch (type)
	{
	case SYS_NET_SOCK_STREAM:
	case SYS_NET_SOCK_DGRAM:
	{
		static_cast<lv2_socket_native*>(this)->save(ar);
		break;
	}
	case SYS_NET_SOCK_RAW: static_cast<lv2_socket_raw*>(this)->save(ar); break;
	case SYS_NET_SOCK_DGRAM_P2P: static_cast<lv2_socket_p2p*>(this)->save(ar); break;
	case SYS_NET_SOCK_STREAM_P2P: static_cast<lv2_socket_p2ps*>(this)->save(ar); break;
	}
}

void sys_net_dump_data(std::string_view desc, const u8* data, s32 len, const void* addr)
{
	const sys_net_sockaddr_in_p2p* p2p_addr = reinterpret_cast<const sys_net_sockaddr_in_p2p*>(addr);

	if (p2p_addr)
		sys_net_dump.trace("%s(%s:%d:%d): %s", desc, np::ip_to_string(std::bit_cast<u32>(p2p_addr->sin_addr)), p2p_addr->sin_port, p2p_addr->sin_vport, fmt::buf_to_hexstring(data, len));
	else
		sys_net_dump.trace("%s: %s", desc, fmt::buf_to_hexstring(data, len));
}

error_code sys_net_bnet_accept(ppu_thread& ppu, s32 s, vm::ptr<sys_net_sockaddr> addr, vm::ptr<u32> paddrlen)
{
	ppu.state += cpu_flag::wait;

	sys_net.warning("sys_net_bnet_accept(s=%d, addr=*0x%x, paddrlen=*0x%x)", s, addr, paddrlen);

	if (addr.operator bool() != paddrlen.operator bool() || (paddrlen && *paddrlen < addr.size()))
	{
		return -SYS_NET_EINVAL;
	}

	s32 result = 0;
	sys_net_sockaddr sn_addr{};
	shared_ptr<lv2_socket> new_socket{};

	const auto sock = idm::check<lv2_socket>(s, [&, notify = lv2_obj::notify_all_t()](lv2_socket& sock)
		{
			auto [success, res, res_socket, res_addr] = sock.accept();

			if (success)
			{
				result  = res;
				sn_addr = res_addr;
				new_socket = std::move(res_socket);
				return true;
			}

			auto lock = sock.lock();

			sock.poll_queue(idm::get_unlocked<named_thread<ppu_thread>>(ppu.id), lv2_socket::poll_t::read, [&](bs_t<lv2_socket::poll_t> events) -> bool
				{
					if (events & lv2_socket::poll_t::read)
					{
						auto [success, res, res_socket, res_addr] = sock.accept(false);
						if (success)
						{
							result  = res;
							sn_addr = res_addr;
							new_socket = std::move(res_socket);
							lv2_obj::awake(&ppu);
							return success;
						}
					}

					sock.set_poll_event(lv2_socket::poll_t::read);
					return false;
				});

			lv2_obj::prepare_for_sleep(ppu);
			lv2_obj::sleep(ppu);
			return false;
		});

	if (!sock)
	{
		return -SYS_NET_EBADF;
	}

	if (!sock.ret)
	{
		while (auto state = ppu.state.fetch_sub(cpu_flag::signal))
		{
			if (is_stopped(state))
			{
				return {};
			}

			if (state & cpu_flag::signal)
			{
				break;
			}

			ppu.state.wait(state);
		}

		if (ppu.gpr[3] == static_cast<u64>(-SYS_NET_EINTR))
		{
			return -SYS_NET_EINTR;
		}

		if (result < 0)
		{
			return sys_net_error{result};
		}
	}

	if (result < 0)
	{
		return sys_net_error{result};
	}

	s32 id_ps3 = result;

	if (!id_ps3)
	{
		ensure(new_socket);
		id_ps3 = idm::import_existing<lv2_socket>(new_socket);
		if (id_ps3 == id_manager::id_traits<lv2_socket>::invalid)
		{
			return -SYS_NET_EMFILE;
		}
	}

	static_cast<void>(ppu.test_stopped());

	if (addr)
	{
		*paddrlen = sizeof(sys_net_sockaddr_in);
		*addr     = sn_addr;
	}

	// Socket ID
	return not_an_error(id_ps3);
}

error_code sys_net_bnet_bind(ppu_thread& ppu, s32 s, vm::cptr<sys_net_sockaddr> addr, u32 addrlen)
{
	ppu.state += cpu_flag::wait;

	sys_net.warning("sys_net_bnet_bind(s=%d, addr=*0x%x, addrlen=%u)", s, addr, addrlen);

	if (!addr || addrlen < addr.size())
	{
		return -SYS_NET_EINVAL;
	}

	if (!idm::check_unlocked<lv2_socket>(s))
	{
		return -SYS_NET_EBADF;
	}

	const sys_net_sockaddr sn_addr = *addr;

	// 0 presumably defaults to AF_INET(to check?)
	if (sn_addr.sa_family != SYS_NET_AF_INET && sn_addr.sa_family != SYS_NET_AF_UNSPEC)
	{
		sys_net.error("sys_net_bnet_bind: unsupported sa_family (%d)", sn_addr.sa_family);
		return -SYS_NET_EAFNOSUPPORT;
	}

	const auto sock = idm::check<lv2_socket>(s, [&, notify = lv2_obj::notify_all_t()](lv2_socket& sock) -> s32
		{
			return sock.bind(sn_addr);
		});

	if (!sock)
	{
		return -SYS_NET_EBADF;
	}

	if (sock.ret)
	{
		return sys_net_error{sock.ret};
	}

	return CELL_OK;
}

error_code sys_net_bnet_connect(ppu_thread& ppu, s32 s, vm::ptr<sys_net_sockaddr> addr, u32 addrlen)
{
	ppu.state += cpu_flag::wait;

	sys_net.warning("sys_net_bnet_connect(s=%d, addr=*0x%x, addrlen=%u)", s, addr, addrlen);

	if (!addr || addrlen < addr.size())
	{
		return -SYS_NET_EINVAL;
	}

	if (addr->sa_family != SYS_NET_AF_INET)
	{
		sys_net.error("sys_net_bnet_connect(s=%d): unsupported sa_family (%d)", s, addr->sa_family);
		return -SYS_NET_EAFNOSUPPORT;
	}

	if (!idm::check_unlocked<lv2_socket>(s))
	{
		return -SYS_NET_EBADF;
	}

	s32 result               = 0;
	sys_net_sockaddr sn_addr = *addr;

	const auto sock = idm::check<lv2_socket>(s, [&, notify = lv2_obj::notify_all_t()](lv2_socket& sock)
		{
			const auto success = sock.connect(sn_addr);

			if (success)
			{
				result = *success;
				return true;
			}

			auto lock = sock.lock();

			sock.poll_queue(idm::get_unlocked<named_thread<ppu_thread>>(ppu.id), lv2_socket::poll_t::write, [&](bs_t<lv2_socket::poll_t> events) -> bool
				{
					if (events & lv2_socket::poll_t::write)
					{
						result = sock.connect_followup();

						lv2_obj::awake(&ppu);
						return true;
					}
					sock.set_poll_event(lv2_socket::poll_t::write);
					return false;
				});

			lv2_obj::prepare_for_sleep(ppu);
			lv2_obj::sleep(ppu);
			return false;
		});

	if (!sock)
	{
		return -SYS_NET_EBADF;
	}

	if (sock.ret)
	{
		if (result < 0)
		{
			return sys_net_error{result};
		}

		return not_an_error(result);
	}

	while (auto state = ppu.state.fetch_sub(cpu_flag::signal))
	{
		if (is_stopped(state))
		{
			return {};
		}

		if (state & cpu_flag::signal)
		{
			break;
		}

		ppu.state.wait(state);
	}

	if (ppu.gpr[3] == static_cast<u64>(-SYS_NET_EINTR))
	{
		return -SYS_NET_EINTR;
	}

	if (result)
	{
		if (result < 0)
		{
			return sys_net_error{result};
		}

		return not_an_error(result);
	}

	return CELL_OK;
}

error_code sys_net_bnet_getpeername(ppu_thread& ppu, s32 s, vm::ptr<sys_net_sockaddr> addr, vm::ptr<u32> paddrlen)
{
	ppu.state += cpu_flag::wait;

	sys_net.warning("sys_net_bnet_getpeername(s=%d, addr=*0x%x, paddrlen=*0x%x)", s, addr, paddrlen);

	// Note: paddrlen is both an input and output argument
	if (!addr || !paddrlen || *paddrlen < addr.size())
	{
		return -SYS_NET_EINVAL;
	}

	const auto sock = idm::check<lv2_socket>(s, [&, notify = lv2_obj::notify_all_t()](lv2_socket& sock) -> s32
		{
			auto [res, sn_addr] = sock.getpeername();

			if (res == CELL_OK)
			{
				*paddrlen = sizeof(sys_net_sockaddr);
				*addr     = sn_addr;
			}

			return res;
		});

	if (!sock)
	{
		return -SYS_NET_EBADF;
	}

	if (sock.ret < 0)
	{
		return sys_net_error{sock.ret};
	}

	return CELL_OK;
}

error_code sys_net_bnet_getsockname(ppu_thread& ppu, s32 s, vm::ptr<sys_net_sockaddr> addr, vm::ptr<u32> paddrlen)
{
	ppu.state += cpu_flag::wait;

	sys_net.warning("sys_net_bnet_getsockname(s=%d, addr=*0x%x, paddrlen=*0x%x)", s, addr, paddrlen);

	// Note: paddrlen is both an input and output argument
	if (!addr || !paddrlen || *paddrlen < addr.size())
	{
		return -SYS_NET_EINVAL;
	}

	const auto sock = idm::check<lv2_socket>(s, [&, notify = lv2_obj::notify_all_t()](lv2_socket& sock) -> s32
		{
			auto [res, sn_addr] = sock.getsockname();

			if (res == CELL_OK)
			{
				*paddrlen = sizeof(sys_net_sockaddr);
				*addr     = sn_addr;
			}

			return res;
		});

	if (!sock)
	{
		return -SYS_NET_EBADF;
	}

	if (sock.ret < 0)
	{
		return sys_net_error{sock.ret};
	}

	return CELL_OK;
}

error_code sys_net_bnet_getsockopt(ppu_thread& ppu, s32 s, s32 level, s32 optname, vm::ptr<void> optval, vm::ptr<u32> optlen)
{
	ppu.state += cpu_flag::wait;

	switch (level)
	{
	case SYS_NET_SOL_SOCKET:
		sys_net.warning("sys_net_bnet_getsockopt(s=%d, level=SYS_NET_SOL_SOCKET, optname=%s, optval=*0x%x, optlen=%u)", s, static_cast<lv2_socket_option>(optname), optval, optlen);
		break;
	case SYS_NET_IPPROTO_TCP:
		sys_net.warning("sys_net_bnet_getsockopt(s=%d, level=SYS_NET_IPPROTO_TCP, optname=%s, optval=*0x%x, optlen=%u)", s, static_cast<lv2_tcp_option>(optname), optval, optlen);
		break;
	case SYS_NET_IPPROTO_IP:
		sys_net.warning("sys_net_bnet_getsockopt(s=%d, level=SYS_NET_IPPROTO_IP, optname=%s, optval=*0x%x, optlen=%u)", s, static_cast<lv2_ip_option>(optname), optval, optlen);
		break;
	default:
		sys_net.warning("sys_net_bnet_getsockopt(s=%d, level=0x%x, optname=0x%x, optval=*0x%x, optlen=%u)", s, level, optname, optval, optlen);
		break;
	}

	// getsockopt can succeed with a len < expected len, it will just copy a limited number of the bytes
	if (!optval || !optlen)
	{
		return -SYS_NET_EINVAL;
	}

	const u32 len = *optlen;

	if (!len)
	{
		return -SYS_NET_EINVAL;
	}

	const auto sock = idm::check<lv2_socket>(s, [&, notify = lv2_obj::notify_all_t()](lv2_socket& sock) -> s32
		{
			const auto& [res, out_val, out_len] = sock.getsockopt(level, optname, *optlen);

			if (res == CELL_OK)
			{
				const u32 len_copied = std::min(out_len, len);
				std::memcpy(optval.get_ptr(), out_val.ch, len_copied);
				*optlen = len_copied;
			}

			return res;
		});

	if (!sock)
	{
		return -SYS_NET_EBADF;
	}

	if (sock.ret < 0)
	{
		return sys_net_error{sock.ret};
	}

	return CELL_OK;
}

error_code sys_net_bnet_listen(ppu_thread& ppu, s32 s, s32 backlog)
{
	ppu.state += cpu_flag::wait;

	sys_net.warning("sys_net_bnet_listen(s=%d, backlog=%d)", s, backlog);

	if (backlog <= 0)
	{
		return -SYS_NET_EINVAL;
	}

	const auto sock = idm::check<lv2_socket>(s, [&, notify = lv2_obj::notify_all_t()](lv2_socket& sock) -> s32
		{
			return sock.listen(backlog);
		});

	if (!sock)
	{
		return -SYS_NET_EBADF;
	}

	if (sock.ret < 0)
	{
		return sys_net_error{sock.ret};
	}

	return CELL_OK;
}

error_code sys_net_bnet_recvfrom(ppu_thread& ppu, s32 s, vm::ptr<void> buf, u32 len, s32 flags, vm::ptr<sys_net_sockaddr> addr, vm::ptr<u32> paddrlen)
{
	ppu.state += cpu_flag::wait;

	sys_net.trace("sys_net_bnet_recvfrom(s=%d, buf=*0x%x, len=%u, flags=0x%x, addr=*0x%x, paddrlen=*0x%x)", s, buf, len, flags, addr, paddrlen);

	// If addr is null, paddrlen must be null as well
	if (!buf || !len || addr.operator bool() != paddrlen.operator bool())
	{
		return -SYS_NET_EINVAL;
	}

	if (flags & ~(SYS_NET_MSG_PEEK | SYS_NET_MSG_DONTWAIT | SYS_NET_MSG_WAITALL | SYS_NET_MSG_USECRYPTO | SYS_NET_MSG_USESIGNATURE))
	{
		fmt::throw_exception("sys_net_bnet_recvfrom(s=%d): unknown flags (0x%x)", s, flags);
	}

	s32 result = 0;
	sys_net_sockaddr sn_addr{};
	u32 received = 0;
	const auto receive = [&](lv2_socket& sock)
	{
#ifdef _WIN32
		const bool wait_all = sock.get_type() == SYS_NET_SOCK_STREAM &&
			(flags & (SYS_NET_MSG_WAITALL | SYS_NET_MSG_PEEK)) == SYS_NET_MSG_WAITALL;
#else
		constexpr bool wait_all = false;
#endif
		while (received < len)
		{
			const auto packet = sock.recvfrom(flags, len - received, false);
			if (!packet)
				return false;

			const auto& [res, vec, res_addr] = *packet;
			if (res <= 0)
			{
				result = received ? static_cast<s32>(received) : res;
				return true;
			}

			sn_addr = res_addr;
			std::memcpy(static_cast<u8*>(buf.get_ptr()) + received, vec.data(), res);
			sys_net_dump_data("recvfrom", vec.data(), res, &res_addr);
			received += res;
			result = static_cast<s32>(received);
			if (!wait_all)
				break;
		}
		return true;
	};

	const auto sock = idm::check<lv2_socket>(s, [&, notify = lv2_obj::notify_all_t()](lv2_socket& sock)
		{
			auto lock = sock.lock();

			if (receive(sock))
				return true;

			sock.poll_queue(idm::get_unlocked<named_thread<ppu_thread>>(ppu.id), lv2_socket::poll_t::read, [&](bs_t<lv2_socket::poll_t> events) -> bool
				{
					if (events & lv2_socket::poll_t::read && receive(sock))
					{
						lv2_obj::awake(&ppu);
						return true;
					}

					if (sock.so_rcvtimeo && get_guest_system_time() - ppu.start_time > sock.so_rcvtimeo)
					{
						result = received ? static_cast<s32>(received) : -SYS_NET_EWOULDBLOCK;
						lv2_obj::awake(&ppu);
						return true;
					}

					sock.set_poll_event(lv2_socket::poll_t::read);
					return false;
				});

			lv2_obj::prepare_for_sleep(ppu);
			lv2_obj::sleep(ppu);
			return false;
		});

	if (!sock)
	{
		return -SYS_NET_EBADF;
	}

	if (!sock.ret)
	{

		while (auto state = ppu.state.fetch_sub(cpu_flag::signal))
		{
			if (is_stopped(state))
			{
				return {};
			}

			if (state & cpu_flag::signal)
			{
				break;
			}

			ppu.state.wait(state);
		}

		if (ppu.gpr[3] == static_cast<u64>(-SYS_NET_EINTR))
		{
			return received ? not_an_error(received) : error_code{-SYS_NET_EINTR};
		}
	}

	static_cast<void>(ppu.test_stopped());

	if (result == -SYS_NET_EWOULDBLOCK)
	{
		return not_an_error(result);
	}

	if (result >= 0)
	{
		if (addr)
		{
			*paddrlen = sizeof(sys_net_sockaddr_in);
			*addr     = sn_addr;
		}

		return not_an_error(result);
	}

	return sys_net_error{result};
}

error_code sys_net_bnet_recvmsg(ppu_thread& ppu, s32 s, vm::ptr<sys_net_msghdr> msg, s32 flags)
{
	ppu.state += cpu_flag::wait;

	sys_net.todo("sys_net_bnet_recvmsg(s=%d, msg=*0x%x, flags=0x%x)", s, msg, flags);
	return CELL_OK;
}

error_code sys_net_bnet_sendmsg(ppu_thread& ppu, s32 s, vm::cptr<sys_net_msghdr> msg, s32 flags)
{
	ppu.state += cpu_flag::wait;

	sys_net.warning("sys_net_bnet_sendmsg(s=%d, msg=*0x%x, flags=0x%x)", s, msg, flags);

	if (flags & ~(SYS_NET_MSG_DONTWAIT | SYS_NET_MSG_WAITALL | SYS_NET_MSG_USECRYPTO | SYS_NET_MSG_USESIGNATURE))
	{
		fmt::throw_exception("sys_net_bnet_sendmsg(s=%d): unknown flags (0x%x)", s, flags);
	}

	s32 result{};

	const auto sock = idm::check<lv2_socket>(s, [&, notify = lv2_obj::notify_all_t()](lv2_socket& sock)
		{
			auto netmsg = msg.get_ptr();
			const auto success = sock.sendmsg(flags, *netmsg);

			if (success)
			{
				result = *success;

				return true;
			}

			auto lock = sock.lock();

			sock.poll_queue(idm::get_unlocked<named_thread<ppu_thread>>(ppu.id), lv2_socket::poll_t::write, [&](bs_t<lv2_socket::poll_t> events) -> bool
				{
					if (events & lv2_socket::poll_t::write)
					{
						const auto success = sock.sendmsg(flags, *netmsg, false);

						if (success)
						{
							result = *success;
							lv2_obj::awake(&ppu);
							return true;
						}
					}

					if (sock.so_sendtimeo && get_guest_system_time() - ppu.start_time > sock.so_sendtimeo)
					{
						result = -SYS_NET_EWOULDBLOCK;
						lv2_obj::awake(&ppu);
						return true;
					}

					sock.set_poll_event(lv2_socket::poll_t::write);
					return false;
				});

			lv2_obj::prepare_for_sleep(ppu);
			lv2_obj::sleep(ppu);
			return false;
		});

	if (!sock)
	{
		return -SYS_NET_EBADF;
	}

	if (!sock.ret)
	{
		while (true)
		{
			const auto state = ppu.state.fetch_sub(cpu_flag::signal);
			if (is_stopped(state) || state & cpu_flag::signal)
			{
				break;
			}
			ppu.state.wait(state);
		}

		if (ppu.gpr[3] == static_cast<u64>(-SYS_NET_EINTR))
		{
			return -SYS_NET_EINTR;
		}
	}

	if (result >= 0 || result == -SYS_NET_EWOULDBLOCK)
	{
		return not_an_error(result);
	}


	return sys_net_error{result};
}

error_code sys_net_bnet_sendto(ppu_thread& ppu, s32 s, vm::cptr<void> buf, u32 len, s32 flags, vm::cptr<sys_net_sockaddr> addr, u32 addrlen)
{
	ppu.state += cpu_flag::wait;

	sys_net.trace("sys_net_bnet_sendto(s=%d, buf=*0x%x, len=%u, flags=0x%x, addr=*0x%x, addrlen=%u)", s, buf, len, flags, addr, addrlen);

	if (flags & ~(SYS_NET_MSG_DONTWAIT | SYS_NET_MSG_WAITALL | SYS_NET_MSG_USECRYPTO | SYS_NET_MSG_USESIGNATURE))
	{
		fmt::throw_exception("sys_net_bnet_sendto(s=%d): unknown flags (0x%x)", s, flags);
	}

	if (addr && addrlen < sizeof(sys_net_sockaddr))
	{
		sys_net.error("sys_net_bnet_sendto(s=%d): bad addrlen (%u)", s, addrlen);
		return -SYS_NET_EINVAL;
	}

	if (addr && addr->sa_family != SYS_NET_AF_INET)
	{
		sys_net.error("sys_net_bnet_sendto(s=%d): unsupported sa_family (%d)", s, addr->sa_family);
		return -SYS_NET_EAFNOSUPPORT;
	}

	sys_net_dump_data("sendto", static_cast<const u8*>(buf.get_ptr()), len, addr ? addr.get_ptr() : nullptr);

	const std::optional<sys_net_sockaddr> sn_addr = addr ? std::optional<sys_net_sockaddr>(*addr) : std::nullopt;
	const std::vector<u8> buf_copy(vm::_ptr<const char>(buf.addr()), vm::_ptr<const char>(buf.addr()) + len);
	s32 result{};

	const auto sock = idm::check<lv2_socket>(s, [&, notify = lv2_obj::notify_all_t()](lv2_socket& sock)
		{
			auto success = sock.sendto(flags, buf_copy, sn_addr);

			if (success)
			{
				result = *success;
				return true;
			}

			auto lock = sock.lock();

			// Enable write event
			sock.poll_queue(idm::get_unlocked<named_thread<ppu_thread>>(ppu.id), lv2_socket::poll_t::write, [&](bs_t<lv2_socket::poll_t> events) -> bool
				{
					if (events & lv2_socket::poll_t::write)
					{
						auto success = sock.sendto(flags, buf_copy, sn_addr, false);
						if (success)
						{
							result = *success;
							lv2_obj::awake(&ppu);
							return true;
						}
					}

					if (sock.so_sendtimeo && get_guest_system_time() - ppu.start_time > sock.so_sendtimeo)
					{
						result = -SYS_NET_EWOULDBLOCK;
						lv2_obj::awake(&ppu);
						return true;
					}

					sock.set_poll_event(lv2_socket::poll_t::write);
					return false;
				});

			lv2_obj::prepare_for_sleep(ppu);
			lv2_obj::sleep(ppu);
			return false;
		});

	if (!sock)
	{
		return -SYS_NET_EBADF;
	}

	if (!sock.ret)
	{
		while (true)
		{
			const auto state = ppu.state.fetch_sub(cpu_flag::signal);
			if (is_stopped(state) || state & cpu_flag::signal)
			{
				break;
			}
			ppu.state.wait(state);
		}

		if (ppu.gpr[3] == static_cast<u64>(-SYS_NET_EINTR))
		{
			return -SYS_NET_EINTR;
		}
	}

	if (result >= 0 || result == -SYS_NET_EWOULDBLOCK)
	{
		return not_an_error(result);
	}

	return sys_net_error{result};
}

error_code sys_net_bnet_setsockopt(ppu_thread& ppu, s32 s, s32 level, s32 optname, vm::cptr<void> optval, u32 optlen)
{
	ppu.state += cpu_flag::wait;

	switch (level)
	{
	case SYS_NET_SOL_SOCKET:
		sys_net.warning("sys_net_bnet_setsockopt(s=%d, level=SYS_NET_SOL_SOCKET, optname=%s, optval=*0x%x, optlen=%u)", s, static_cast<lv2_socket_option>(optname), optval, optlen);
		break;
	case SYS_NET_IPPROTO_TCP:
		sys_net.warning("sys_net_bnet_setsockopt(s=%d, level=SYS_NET_IPPROTO_TCP, optname=%s, optval=*0x%x, optlen=%u)", s, static_cast<lv2_tcp_option>(optname), optval, optlen);
		break;
	case SYS_NET_IPPROTO_IP:
		sys_net.warning("sys_net_bnet_setsockopt(s=%d, level=SYS_NET_IPPROTO_IP, optname=%s, optval=*0x%x, optlen=%u)", s, static_cast<lv2_ip_option>(optname), optval, optlen);
		break;
	default:
		sys_net.warning("sys_net_bnet_setsockopt(s=%d, level=0x%x, optname=0x%x, optval=*0x%x, optlen=%u)", s, level, optname, optval, optlen);
		break;
	}

	switch (optlen)
	{
	case 1:
		sys_net.warning("optval: 0x%02X", *static_cast<const u8*>(optval.get_ptr()));
		break;
	case 2:
		sys_net.warning("optval: 0x%04X", *static_cast<const be_t<u16>*>(optval.get_ptr()));
		break;
	case 4:
		sys_net.warning("optval: 0x%08X", *static_cast<const be_t<u32>*>(optval.get_ptr()));
		break;
	case 8:
		sys_net.warning("optval: 0x%016X", *static_cast<const be_t<u64>*>(optval.get_ptr()));
		break;
	}

	// setsockopt will succeed for any len >= expected len
	// Pier: BSD takes IP_MULTICAST_TTL / IP_MULTICAST_LOOP as a single byte; the firmware's DHCP client does so
	const bool byte_option = optlen == 1 && level == SYS_NET_IPPROTO_IP && (optname == SYS_NET_IP_MULTICAST_TTL || optname == SYS_NET_IP_MULTICAST_LOOP);

	if (optlen < sizeof(s32) && !byte_option)
	{
		return -SYS_NET_EINVAL;
	}

	std::vector<u8> optval_copy(vm::_ptr<u8>(optval.addr()), vm::_ptr<u8>(optval.addr() + optlen));

	if (byte_option)
	{
		// Widen to the big-endian s32 the sockets read
		optval_copy = {0, 0, 0, optval_copy[0]};
	}

	const auto sock = idm::check<lv2_socket>(s, [&, notify = lv2_obj::notify_all_t()](lv2_socket& sock) -> s32
		{
			return sock.setsockopt(level, optname, optval_copy);
		});

	if (!sock)
	{
		return -SYS_NET_EBADF;
	}

	if (sock.ret < 0)
	{
		return sys_net_error{sock.ret};
	}

	return not_an_error(sock.ret);
}

error_code sys_net_bnet_shutdown(ppu_thread& ppu, s32 s, s32 how)
{
	ppu.state += cpu_flag::wait;

	sys_net.warning("sys_net_bnet_shutdown(s=%d, how=%d)", s, how);

	if (how < 0 || how > 2)
	{
		return -SYS_NET_EINVAL;
	}

	const auto sock = idm::check<lv2_socket>(s, [&, notify = lv2_obj::notify_all_t()](lv2_socket& sock) -> s32
		{
			return sock.shutdown(how);
		});

	if (!sock)
	{
		return -SYS_NET_EBADF;
	}

	if (sock.ret < 0)
	{
		return sys_net_error{sock.ret};
	}

	return CELL_OK;
}

error_code sys_net_bnet_socket(ppu_thread& ppu, lv2_socket_family family, lv2_socket_type type, lv2_ip_protocol protocol)
{
	ppu.state += cpu_flag::wait;

	sys_net.warning("sys_net_bnet_socket(family=%s, type=%s, protocol=%s)", family, type, protocol);

	if (family != SYS_NET_AF_INET)
	{
		sys_net.error("sys_net_bnet_socket(): unknown family (%d)", family);
	}

	// Pier: the firmware's DHCP client also opens socket(AF_INET, 7, 0) next to its UDP socket. Only ioctl()s are
	// issued on it (and it is polled, never readable), so the inert raw socket is enough.
	if (static_cast<s32>(type) == 7)
	{
		sys_net.notice("sys_net_bnet_socket(): type 7 served by a raw stub");
		type = SYS_NET_SOCK_RAW;
	}

	if (type != SYS_NET_SOCK_STREAM && type != SYS_NET_SOCK_DGRAM && type != SYS_NET_SOCK_RAW && type != SYS_NET_SOCK_DGRAM_P2P && type != SYS_NET_SOCK_STREAM_P2P)
	{
		sys_net.error("sys_net_bnet_socket(): unsupported type (%d)", type);
		return -SYS_NET_EPROTONOSUPPORT;
	}

	shared_ptr<lv2_socket> sock_lv2;

	switch (type)
	{
	case SYS_NET_SOCK_STREAM:
	case SYS_NET_SOCK_DGRAM:
	{
		auto lv2_native = make_shared<lv2_socket_native>(family, type, protocol);
		if (s32 result = lv2_native->create_socket(); result < 0)
		{
			return sys_net_error{result};
		}

		sock_lv2 = std::move(lv2_native);
		break;
	}
	case SYS_NET_SOCK_RAW: sock_lv2 = make_shared<lv2_socket_raw>(family, type, protocol); break;
	case SYS_NET_SOCK_DGRAM_P2P: sock_lv2 = make_shared<lv2_socket_p2p>(family, type, protocol); break;
	case SYS_NET_SOCK_STREAM_P2P: sock_lv2 = make_shared<lv2_socket_p2ps>(family, type, protocol); break;
	}

	const s32 s = idm::import_existing<lv2_socket>(sock_lv2);

	// Can't allocate more than 1000 sockets
	if (s == id_manager::id_traits<lv2_socket>::invalid)
	{
		return -SYS_NET_EMFILE;
	}

	sock_lv2->set_lv2_id(s);

	return not_an_error(s);
}

error_code sys_net_bnet_close(ppu_thread& ppu, s32 s)
{
	ppu.state += cpu_flag::wait;

	sys_net.warning("sys_net_bnet_close(s=%d)", s);

	auto sock = idm::withdraw<lv2_socket>(s);

	if (!sock)
	{
		return -SYS_NET_EBADF;
	}

	if (sock->get_queue_size())
	{
		sock->abort_socket(0);
	}

	sock->close();

	{
		// Ensures the socket has no lingering copy from the network threads
		std::scoped_lock threads_lock(g_fxo->get<network_context>().mutex_thread_loop, g_fxo->get<p2p_context>().mutex_thread_loop);
		sock.reset();
	}

	return CELL_OK;
}

error_code sys_net_bnet_poll(ppu_thread& ppu, vm::ptr<sys_net_pollfd> fds, s32 nfds, s32 ms)
{
	ppu.state += cpu_flag::wait;

	sys_net.trace("sys_net_bnet_poll(fds=*0x%x, nfds=%d, ms=%d)", fds, nfds, ms);

	if (nfds <= 0)
	{
		return not_an_error(0);
	}

	atomic_t<s32> signaled{0};
	bool has_sockets = false;
	u64 timeout = ms < 0 ? 0 : ms * 1000ull;

	std::vector<sys_net_pollfd> fds_buf;

	{
		fds_buf.assign(fds.get_ptr(), fds.get_ptr() + nfds);

		lv2_obj::prepare_for_sleep(ppu);

		std::unique_lock nw_lock(g_fxo->get<network_context>().mutex_thread_loop);
		std::unique_lock p2p_lock(g_fxo->get<p2p_context>().mutex_thread_loop);
		std::shared_lock lock(id_manager::g_mutex);

		std::vector<::pollfd> _fds(nfds);
#ifdef _WIN32
		std::vector<bool> connecting(nfds);
#endif

		for (s32 i = 0; i < nfds; i++)
		{
			_fds[i].fd         = -1;
			fds_buf[i].revents = 0;

			if (fds_buf[i].fd < 0)
			{
				continue;
			}

			if (auto sock = idm::check_unlocked<lv2_socket>(fds_buf[i].fd))
			{
				has_sockets = true;
				sock->poll(fds_buf[i], _fds[i]);
#ifdef _WIN32
				connecting[i] = sock->is_connecting();
#endif
			}
			else
			{
				fds_buf[i].revents |= SYS_NET_POLLNVAL;
			}
		}

#ifdef _WIN32
		windows_poll(_fds, nfds, 0, connecting);
#else
		::poll(_fds.data(), nfds, 0);
#endif
		for (s32 i = 0; i < nfds; i++)
		{
			if (_fds[i].revents & (POLLIN | POLLHUP))
				fds_buf[i].revents |= SYS_NET_POLLIN;
			if (_fds[i].revents & POLLOUT)
				fds_buf[i].revents |= SYS_NET_POLLOUT;
			if (_fds[i].revents & POLLERR)
				fds_buf[i].revents |= SYS_NET_POLLERR;

			if (fds_buf[i].revents)
			{
				signaled++;
			}
		}

		if (ms == 0 || signaled)
		{
			lock.unlock();
			p2p_lock.unlock();
			nw_lock.unlock();
			std::memcpy(fds.get_ptr(), fds_buf.data(), nfds * sizeof(sys_net_pollfd));
			return not_an_error(signaled);
		}

		for (s32 i = 0; i < nfds; i++)
		{
			if (fds_buf[i].fd < 0)
			{
				continue;
			}

			if (auto sock = idm::check_unlocked<lv2_socket>(fds_buf[i].fd))
			{
				auto lock = sock->lock();

#ifdef _WIN32
				sock->set_connecting(connecting[i]);
#endif

				bs_t<lv2_socket::poll_t> selected = +lv2_socket::poll_t::error;

				if (fds_buf[i].events & SYS_NET_POLLIN)
					selected += lv2_socket::poll_t::read;
				if (fds_buf[i].events & SYS_NET_POLLOUT)
					selected += lv2_socket::poll_t::write;
				// if (fds_buf[i].events & SYS_NET_POLLPRI) // Unimplemented
				//	selected += lv2_socket::poll::error;

				sock->poll_queue(idm::get_unlocked<named_thread<ppu_thread>>(ppu.id), selected, [sock, selected, &fds_buf, i, &signaled, &ppu](bs_t<lv2_socket::poll_t> events)
					{
						if (events & selected)
						{
							if (events & selected & lv2_socket::poll_t::read)
								fds_buf[i].revents |= SYS_NET_POLLIN;
							if (events & selected & lv2_socket::poll_t::write)
								fds_buf[i].revents |= SYS_NET_POLLOUT;
							if (events & selected & lv2_socket::poll_t::error)
								fds_buf[i].revents |= SYS_NET_POLLERR;

							signaled++;
							sock->queue_wake(&ppu);
							return true;
						}

						sock->set_poll_event(selected);
						return false;
					});
			}
		}

		lv2_obj::sleep(ppu, timeout);
	}

	bool has_timedout = false;

	while (auto state = ppu.state.fetch_sub(cpu_flag::signal))
	{
		if (is_stopped(state))
		{
			return {};
		}

		if (state & cpu_flag::signal)
		{
			break;
		}

		if (timeout)
		{
			if (lv2_obj::wait_timeout(timeout, &ppu))
			{
				// Wait for rescheduling
				if (ppu.check_state())
				{
					return {};
				}

				has_timedout = network_clear_queue(ppu) || !has_sockets;
				clear_ppu_to_awake(ppu);
				ppu.state -= cpu_flag::signal;
				break;
			}
		}
		else
		{
			ppu.state.wait(state);
		}
	}

	if (!has_timedout && !signaled)
	{
		return -SYS_NET_EINTR;
	}

	std::memcpy(fds.get_ptr(), fds_buf.data(), nfds * sizeof(fds[0]));

	return not_an_error(signaled);
}

error_code sys_net_bnet_select(ppu_thread& ppu, s32 nfds, vm::ptr<sys_net_fd_set> readfds, vm::ptr<sys_net_fd_set> writefds, vm::ptr<sys_net_fd_set> exceptfds, vm::ptr<sys_net_timeval> _timeout)
{
	ppu.state += cpu_flag::wait;

	sys_net.trace("sys_net_bnet_select(nfds=%d, readfds=*0x%x, writefds=*0x%x, exceptfds=*0x%x, timeout=*0x%x(%d:%d))", nfds, readfds, writefds, exceptfds, _timeout, _timeout ? _timeout->tv_sec.value() : 0, _timeout ? _timeout->tv_usec.value() : 0);

	atomic_t<s32> signaled{0};

	if (exceptfds)
	{
		struct log_t
		{
			atomic_t<bool> logged = false;
		};

		if (!g_fxo->get<log_t>().logged.exchange(true))
		{
			sys_net.error("sys_net_bnet_select(): exceptfds not implemented");
		}
	}

	sys_net_fd_set rread{}, _readfds{};
	sys_net_fd_set rwrite{}, _writefds{};
	sys_net_fd_set rexcept{}, _exceptfds{};
	u64 timeout = !_timeout ? 0 : _timeout->tv_sec * 1000000ull + _timeout->tv_usec;
	bool has_sockets = false;

	if (nfds > 0 && nfds <= 1024)
	{
		if (readfds)
			_readfds = *readfds;
		if (writefds)
			_writefds = *writefds;
		if (exceptfds)
			_exceptfds = *exceptfds;

		std::lock_guard nw_lock(g_fxo->get<network_context>().mutex_thread_loop);
		std::lock_guard p2p_lock(g_fxo->get<p2p_context>().mutex_thread_loop);
		reader_lock lock(id_manager::g_mutex);

		std::vector<::pollfd> _fds(nfds);
#ifdef _WIN32
		std::vector<bool> connecting(nfds);
#endif

		for (s32 i = 0; i < nfds; i++)
		{
			_fds[i].fd = -1;
			bs_t<lv2_socket::poll_t> selected{};

			if (readfds && _readfds.bit(i))
				selected += lv2_socket::poll_t::read;
			if (writefds && _writefds.bit(i))
				selected += lv2_socket::poll_t::write;
			// if (exceptfds && _exceptfds.bit(i))
			//	selected += lv2_socket::poll::error;

			if (selected)
			{
				selected += lv2_socket::poll_t::error;
				has_sockets = true;
			}
			else
			{
				continue;
			}

			if (auto sock = idm::check_unlocked<lv2_socket>((lv2_socket::id_base & -1024) + i))
			{
				auto [read_set, write_set, except_set] = sock->select(selected, _fds[i]);

				if (read_set || write_set || except_set)
				{
					signaled++;
				}

				if (read_set)
				{
					rread.set(i);
				}

				if (write_set)
				{
					rwrite.set(i);
				}

				if (except_set)
				{
					rexcept.set(i);
				}

#ifdef _WIN32
				connecting[i] = sock->is_connecting();
#endif
			}
			else
			{
				return -SYS_NET_EBADF;
			}
		}

#ifdef _WIN32
		windows_poll(_fds, nfds, 0, connecting);
#else
		::poll(_fds.data(), nfds, 0);
#endif
		for (s32 i = 0; i < nfds; i++)
		{
			bool sig = false;
			if ((_fds[i].revents & (POLLIN | POLLHUP | POLLERR)) && _readfds.bit(i))
				sig = true, rread.set(i);
			if ((_fds[i].revents & (POLLOUT | POLLERR)) && _writefds.bit(i))
				sig = true, rwrite.set(i);

			if (sig)
			{
				signaled++;
			}
		}

		if ((_timeout && !timeout) || signaled)
		{
			if (readfds)
				*readfds = rread;
			if (writefds)
				*writefds = rwrite;
			if (exceptfds)
				*exceptfds = rexcept;
			return not_an_error(signaled);
		}

		for (s32 i = 0; i < nfds; i++)
		{
			bs_t<lv2_socket::poll_t> selected{};

			if (readfds && _readfds.bit(i))
				selected += lv2_socket::poll_t::read;
			if (writefds && _writefds.bit(i))
				selected += lv2_socket::poll_t::write;
			// if (exceptfds && _exceptfds.bit(i))
			//	selected += lv2_socket::poll_t::error;

			if (selected)
			{
				selected += lv2_socket::poll_t::error;
			}
			else
			{
				continue;
			}

			if (auto sock = idm::check_unlocked<lv2_socket>((lv2_socket::id_base & -1024) + i))
			{
				auto lock = sock->lock();
#ifdef _WIN32
				sock->set_connecting(connecting[i]);
#endif

				sock->poll_queue(idm::get_unlocked<named_thread<ppu_thread>>(ppu.id), selected, [sock, selected, i, &rread, &rwrite, &rexcept, &signaled, &ppu](bs_t<lv2_socket::poll_t> events)
					{
						if (events & selected)
						{
							if (selected & lv2_socket::poll_t::read && events & (lv2_socket::poll_t::read + lv2_socket::poll_t::error))
								rread.set(i);
							if (selected & lv2_socket::poll_t::write && events & (lv2_socket::poll_t::write + lv2_socket::poll_t::error))
								rwrite.set(i);
							// if (events & (selected & lv2_socket::poll::error))
						    //	rexcept.set(i);

							signaled++;
							sock->queue_wake(&ppu);
							return true;
						}

						sock->set_poll_event(selected);
						return false;
					});
			}
			else
			{
				return -SYS_NET_EBADF;
			}
		}

		lv2_obj::sleep(ppu, timeout);
	}
	else
	{
		return -SYS_NET_EINVAL;
	}

	bool has_timedout = false;

	while (auto state = ppu.state.fetch_sub(cpu_flag::signal))
	{
		if (is_stopped(state))
		{
			return {};
		}

		if (state & cpu_flag::signal)
		{
			break;
		}

		if (timeout)
		{
			if (lv2_obj::wait_timeout(timeout, &ppu))
			{
				// Wait for rescheduling
				if (ppu.check_state())
				{
					return {};
				}

				has_timedout = network_clear_queue(ppu) || !has_sockets;
				clear_ppu_to_awake(ppu);
				ppu.state -= cpu_flag::signal;
				break;
			}
		}
		else
		{
			ppu.state.wait(state);
		}
	}

	if (!has_timedout && !signaled)
	{
		return -SYS_NET_EINTR;
	}

	if (readfds)
		*readfds = rread;
	if (writefds)
		*writefds = rwrite;
	if (exceptfds)
		*exceptfds = rexcept;

	return not_an_error(signaled);
}

error_code _sys_net_open_dump(ppu_thread& ppu, s32 len, s32 flags)
{
	ppu.state += cpu_flag::wait;

	sys_net.todo("_sys_net_open_dump(len=%d, flags=0x%x)", len, flags);
	return CELL_OK;
}

error_code _sys_net_read_dump(ppu_thread& ppu, s32 id, vm::ptr<void> buf, s32 len, vm::ptr<s32> pflags)
{
	ppu.state += cpu_flag::wait;

	sys_net.todo("_sys_net_read_dump(id=0x%x, buf=*0x%x, len=%d, pflags=*0x%x)", id, buf, len, pflags);
	return CELL_OK;
}

error_code _sys_net_close_dump(ppu_thread& ppu, s32 id, vm::ptr<s32> pflags)
{
	ppu.state += cpu_flag::wait;

	sys_net.todo("_sys_net_close_dump(id=0x%x, pflags=*0x%x)", id, pflags);
	return CELL_OK;
}

error_code _sys_net_write_dump(ppu_thread& ppu, s32 id, vm::cptr<void> buf, s32 len, u32 unknown)
{
	ppu.state += cpu_flag::wait;

	sys_net.todo("_sys_net_write_dump(id=0x%x, buf=*0x%x, len=%d, unk=0x%x)", id, buf, len, unknown);
	return CELL_OK;
}

error_code lv2_socket::abort_socket(s32 flags)
{
	decltype(queue) qcopy;
	{
		std::lock_guard lock(mutex);

		if (queue.empty())
		{
			if (flags & SYS_NET_ABORT_STRICT_CHECK)
			{
				// Strict error checking: ENOENT if nothing happened
				return -SYS_NET_ENOENT;
			}

			// TODO: Abort the subsequent function called on this socket (need to investigate correct behaviour)
			return CELL_OK;
		}

		qcopy = std::move(queue);
		queue = {};
		events.store({});
	}

	for (auto& [ppu, _] : qcopy)
	{
		if (!ppu)
			continue;

		// Avoid possible double signaling
		network_clear_queue(*ppu);
		clear_ppu_to_awake(*ppu);

		sys_net.warning("lv2_socket::abort_socket(): waking up \"%s\": (func: %s, r3=0x%x, r4=0x%x, r5=0x%x, r6=0x%x)", ppu->get_name(), ppu->current_function, ppu->gpr[3], ppu->gpr[4], ppu->gpr[5], ppu->gpr[6]);
		ppu->gpr[3] = static_cast<u64>(-SYS_NET_EINTR);
		lv2_obj::append(ppu.get());
	}

	const u32 num_waiters = ::size32(qcopy);
	if (num_waiters && (type == SYS_NET_SOCK_STREAM || type == SYS_NET_SOCK_DGRAM))
	{
		auto& nc = g_fxo->get<network_context>();
		const u32 prev_value = nc.num_polls.fetch_sub(num_waiters);
		ensure(prev_value >= num_waiters);
	}

	lv2_obj::awake_all();
	return CELL_OK;
}

error_code sys_net_abort(ppu_thread& ppu, s32 type, u64 arg, s32 flags)
{
	ppu.state += cpu_flag::wait;

	sys_net.warning("sys_net_abort(type=%d, arg=0x%x, flags=0x%x)", type, arg, flags);

	enum abort_type : s32
	{
		_socket,
		resolver,
		type_2, // ??
		type_3, // ??
		all,
	};

	switch (type)
	{
	case _socket:
	{
		std::scoped_lock threads_lock(g_fxo->get<network_context>().mutex_thread_loop, g_fxo->get<p2p_context>().mutex_thread_loop);

		const auto sock = idm::get_unlocked<lv2_socket>(static_cast<u32>(arg));

		if (!sock)
		{
			return -SYS_NET_EBADF;
		}

		return sock->abort_socket(flags);
	}
	case all:
	{
		std::vector<u32> sockets;

		idm::select<lv2_socket>([&](u32 id, lv2_socket&)
		{
			sockets.emplace_back(id);
		});

		s32 failed = 0;

		for (u32 id : sockets)
		{
			const auto sock = idm::withdraw<lv2_socket>(id);

			if (!sock)
			{
				failed++;
				continue;
			}

			if (sock->get_queue_size())
				sys_net.error("ABORT 4");

			sock->close();

			sys_net.success("lv2_socket::handle_abort(): Closed socket %d", id);
		}

		// Ensures the socket has no lingering copy from the network threads
		g_fxo->get<network_context>().mutex_thread_loop.lock_unlock();
		g_fxo->get<p2p_context>().mutex_thread_loop.lock_unlock();

		return not_an_error(::narrow<s32>(sockets.size()) - failed);
	}
	case resolver:
	case type_2:
	case type_3:
	{
		break;
	}
	default: return -SYS_NET_EINVAL;
	}

	return CELL_OK;
}

struct net_infoctl_cmd_6_t
{
	be_t<s32> sock_id;
	be_t<u32> zero_0;
	be_t<u32> zero_1;
	vm::bptr<sys_net_sockinfo_t> sock_info;
	be_t<s32> n;
	be_t<u32> zero_2;
};

struct net_infoctl_cmd_9_t
{
	be_t<u32> zero;
	vm::bptr<char> server_name;
	// More (TODO)
};

static void net_write_sockinfo(s32 s, lv2_socket& sock, sys_net_sockinfo_t& info)
{
	info = {};
	info.s = s;

	switch (sock.get_type())
	{
	case SYS_NET_SOCK_DGRAM:
	case SYS_NET_SOCK_DGRAM_P2P:
		info.proto = SYS_NET_IPPROTO_UDP;
		break;
	case SYS_NET_SOCK_STREAM:
	case SYS_NET_SOCK_STREAM_P2P:
		info.proto = SYS_NET_IPPROTO_TCP;
		break;
	default:
		info.proto = static_cast<s32>(sock.get_protocol());
		break;
	}

	if (const auto [res, sn_addr] = sock.getsockname(); res == CELL_OK)
	{
		const auto* addr_in = reinterpret_cast<const sys_net_sockaddr_in*>(&sn_addr);
		info.local_adr._s_addr = addr_in->sin_addr;
		info.local_port = addr_in->sin_port;
	}

	if (const auto [res, sn_addr] = sock.getpeername(); res == CELL_OK)
	{
		const auto* addr_in = reinterpret_cast<const sys_net_sockaddr_in*>(&sn_addr);
		info.remote_adr._s_addr = addr_in->sin_addr;
		info.remote_port = addr_in->sin_port;
	}

	sock.get_sockinfo(info);

	sys_net.trace("sys_net_infoctl(cmd=6): %s", info);
}

// Pier: link events of the wired port, defined with the other eth0 emulation below
static error_code net_infoctl_link_events(s32 cmd, vm::ptr<void> arg);

error_code sys_net_infoctl(ppu_thread& ppu, s32 cmd, vm::ptr<void> arg)
{
	ppu.state += cpu_flag::wait;

	if (cmd == 6 || cmd == 9)
		sys_net.notice("sys_net_infoctl(cmd=%d, arg=*0x%x)", cmd, arg);
	else
		sys_net.todo("sys_net_infoctl(cmd=%d, arg=*0x%x)", cmd, arg);

	// TODO
	switch (cmd)
	{
	case 6:
	{
		if (!arg)
		{
			return -SYS_NET_EINVAL;
		}

		vm::ptr<net_infoctl_cmd_6_t> cmd_arg = vm::static_ptr_cast<net_infoctl_cmd_6_t>(arg);

		const vm::bptr<sys_net_sockinfo_t> sock_info = cmd_arg->sock_info;
		const s32 sock_id = cmd_arg->sock_id;
		const s32 max_infos = cmd_arg->n;

		sys_net.trace("cmd 6: sock_id: %d, sock_info: *0x%x, max_infos: %d", sock_id, sock_info, max_infos);

		std::scoped_lock threads_lock(g_fxo->get<network_context>().mutex_thread_loop, g_fxo->get<p2p_context>().mutex_thread_loop);

		if (sock_id == -1)
		{
			if (!sock_info)
			{
				return not_an_error(static_cast<s32>(idm::select<lv2_socket>([](u32, lv2_socket&) {})));
			}

			if (max_infos < 0)
			{
				return -SYS_NET_EINVAL;
			}

			s32 num_infos = 0;

			idm::select<lv2_socket>([&](u32 id, lv2_socket& sock)
				{
					if (num_infos >= max_infos)
					{
						return;
					}

					net_write_sockinfo(static_cast<s32>(id), sock, sock_info[num_infos]);
					num_infos++;
				});

			return not_an_error(num_infos);
		}

		if (!sock_info || max_infos < 1)
		{
			return -SYS_NET_EINVAL;
		}

		const auto sock = idm::check<lv2_socket>(sock_id, [&](lv2_socket& sock)
			{
				net_write_sockinfo(sock_id, sock, sock_info[0]);
			});

		if (!sock)
		{
			return -SYS_NET_EBADF;
		}

		break;
	}
	case 9:
	{
		if (!arg)
		{
			return -SYS_NET_EINVAL;
		}

		auto& nph = g_fxo->get<named_thread<np::np_handler>>();
		std::string nameserver = "nameserver " + np::ip_to_string(nph.get_dns_ip());

		vm::ptr<net_infoctl_cmd_9_t> cmd_arg = vm::static_ptr_cast<net_infoctl_cmd_9_t>(arg);
		cmd_arg->zero = 0;
		std::memcpy(cmd_arg->server_name.get_ptr(), nameserver.c_str(), nameserver.size() + 1);
		break;
	}
	case 55: // Pier: (name, event queue id, event data) register for link events of an interface
	case 56: // Pier: (name) unregister
	{
		return net_infoctl_link_events(cmd, arg);
	}
	default: break;
	}

	return CELL_OK;
}

// ---------------------------------------------------------------------------
// Pier: emulated wired port (eth0) for the VSH network manager (ntm).
// Behaviour observed from the firmware's calls; no firmware code is included.
// ---------------------------------------------------------------------------
namespace
{
	// sys_net_control(ifname*, op, buf*, 4): ifname is a guest C string ("eth0" = wired, "eth1" = WLAN)
	constexpr u32 net_ctl_op_get_ether_link = 0x80020001; // out: be32 one-hot link mode, 0 = no link
	constexpr u32 net_ctl_op_set_ether_mode = 0x81020000; // in:  be32 requested mode (0 = auto)

	// One-hot values VSH accepts from net_ctl_op_get_ether_link (10/100/1000 x half/full)
	constexpr u32 net_link_10_half   = 0x01;
	constexpr u32 net_link_10_full   = 0x02;
	constexpr u32 net_link_100_half  = 0x04;
	constexpr u32 net_link_100_full  = 0x08;
	constexpr u32 net_link_1000_half = 0x10;
	constexpr u32 net_link_1000_full = 0x20;

	// BSD ioctls on struct ifreq { char name[16]; union { sockaddr; be16 flags; ... } } (0x20 bytes)
	constexpr u32 net_siocsifflags = 0x80206910;
	constexpr u32 net_siocgifflags = 0xc0206911;
	constexpr u32 net_siocgiflladdr = 0xc020698c; // Sony: MAC address returned in ifr_addr.sa_data (ifr + 18)

	constexpr u16 net_iff_up        = 0x0001;
	constexpr u16 net_iff_broadcast = 0x0002;
	constexpr u16 net_iff_running   = 0x0040;
	constexpr u16 net_iff_simplex   = 0x0800;
	constexpr u16 net_iff_multicast = 0x8000;

	atomic_t<u16> g_net_eth0_flags{static_cast<u16>(net_iff_broadcast | net_iff_simplex | net_iff_multicast)}; // administratively down
	atomic_t<u32> g_net_eth0_mode{0};

	// ifaddr state of eth0, as assigned by the firmware with SIOCSIFADDR/SIOCSIFNETMASK/SIOCSIFBRDADDR/SIOCAIFADDR
	// (network byte order, 0 = none). It feeds SIOCGIFADDR... and the NET_RT_IFLIST reply (getifaddrs).
	atomic_t<u32> g_net_eth0_ip{0};
	atomic_t<u32> g_net_eth0_mask{0};
	atomic_t<u32> g_net_eth0_brd{0};

	// Link event registration made with sys_net_infoctl(55, ...)
	atomic_t<u32> g_net_eth0_evq{0};
	atomic_t<u64> g_net_eth0_evdata{0};

	constexpr u32 net_siocsifaddr    = 0x8020690c;
	constexpr u32 net_siocsifbrdaddr = 0x80206913;
	constexpr u32 net_siocsifnetmask = 0x80206916;
	constexpr u32 net_siocdifaddr    = 0x80206919;
	constexpr u32 net_siocaifaddr    = 0x8040691a;
	constexpr u32 net_siocgifaddr    = 0xc0206921;
	constexpr u32 net_siocgifbrdaddr = 0xc0206923;
	constexpr u32 net_siocgifnetmask = 0xc0206925;

	bool net_link_is_up()
	{
		// The link follows the host: enabled in settings AND the host has a route (np_handler found an IP)
		return g_cfg.net.net_active == np_internet_status::enabled && g_fxo->get<named_thread<np::np_handler>>().get_net_status() == CELL_NET_CTL_STATE_IPObtained;
	}

	bool net_ifname_is_wired(u32 addr)
	{
		std::string name;
		return addr && vm::read_string(addr, 16, name, true) && name == "eth0";
	}

	u8* net_guest_buf(u32 addr, u32 size, u8 flags)
	{
		return addr && vm::check_addr(addr, flags, size) ? vm::get_super_ptr<u8>(addr) : nullptr;
	}

	// "Link up" event of the wired port: sys_event {source 0, data1 = value given at registration,
	// data2 = 4 (link up; 8 = link down), data3 = negotiated mode}. VSH's ntm thread waits for it before it
	// starts DHCP (VSH 0x32914c wired branch, 0x33a094 wait loop).
	void net_post_link_event()
	{
		const u32 qid = g_net_eth0_evq;

		if (!qid || !net_link_is_up())
		{
			return;
		}

		if (const auto queue = idm::get_unlocked<lv2_obj, lv2_event_queue>(qid))
		{
			lv2_obj::notify_all_t notify;
			const u32 err = static_cast<u32>(queue->send(0, g_net_eth0_evdata, 4, net_link_1000_full));
			sys_net.notice("eth0 link-up event sent to queue 0x%x (data1=0x%llx): %s", qid, g_net_eth0_evdata.load(), err ? "FAILED" : "ok");
		}
		else
		{
			sys_net.error("eth0 link-up event: event queue 0x%x does not exist", qid);
		}
	}

	// Pier workaround/diagnostic. The firmware's DHCP client tells the ntm thread "address bound" with an event
	// (data1 = 0x10, posted from its callback at vsh 0x32b60c) and the ntm thread (blocked in vsh 0x32a170 with
	// mask 570 from 0x32aff8) then continues with state 5 (vsh 0x32a964: ioctl 0xc020697e, SIOCGIFADDR, route dump).
	// In every run so far that continuation never started. Post the same event once the address and netmask have
	// been applied (the last ioctls before the client's own notification). If the client's own event arrives
	// too it is ignored (state 5 waits with a mask without 0x10).
	void net_post_ntm_bound_event()
	{
		const u32 qid = g_net_eth0_evq;

		if (!qid || !g_net_eth0_ip || !g_net_eth0_mask || !net_link_is_up())
		{
			return;
		}

		if (const auto queue = idm::get_unlocked<lv2_obj, lv2_event_queue>(qid))
		{
			lv2_obj::notify_all_t notify;
			const u32 err = static_cast<u32>(queue->send(0, 0x10, 0, 0));
			sys_net.notice("eth0 address applied: bound event 0x10 posted to ntm queue 0x%x: %s", qid, err ? "FAILED" : "ok");
		}
	}

	void net_put16(std::vector<u8>& v, usz off, u32 x)
	{
		v[off] = static_cast<u8>(x >> 8);
		v[off + 1] = static_cast<u8>(x);
	}

	void net_put32(std::vector<u8>& v, usz off, u32 x)
	{
		net_put16(v, off, x >> 16);
		net_put16(v, off + 2, x & 0xffff);
	}

	// NET_RT_IFLIST reply (mib {CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST, 0}) as parsed by libnet's getifaddrs
	// (VSH 0x25f78): RTM_IFINFO (version 3, type 15) for eth0 with its sockaddr_dl, followed by RTM_NEWADDR
	// (type 12) once an address has been assigned. if_nametoindex("eth0") (VSH 0x13728, needed by the DHCP
	// client) walks exactly this list.
	std::vector<u8> net_build_iflist()
	{
		const auto& mac = g_fxo->get<named_thread<np::np_handler>>().get_ether_addr();
		const u32 ip = g_net_eth0_ip;
		const bool up = (g_net_eth0_flags & net_iff_up) != 0;

		std::vector<u8> out(172); // 152 header + roundup4(sizeof sockaddr_dl 18)
		net_put16(out, 0, 172);
		out[2] = 3;  // RTM_VERSION
		out[3] = 15; // RTM_IFINFO
		net_put32(out, 4, 0x10); // RTA_IFP: the parser skips messages without it
		net_put32(out, 8, net_iff_broadcast | net_iff_simplex | net_iff_multicast | (up ? net_iff_up | net_iff_running : 0));
		net_put16(out, 12, 1); // ifindex
		out[16] = 6;  // if_data.ifi_type = IFT_ETHER (contents are copied, not interpreted)
		out[17] = 6;  // ifi_addrlen
		out[18] = 14; // ifi_hdrlen
		out[152] = 18; // sdl_len
		out[153] = 18; // sdl_family = AF_LINK
		net_put16(out, 154, 1); // sdl_index
		out[156] = 6; // sdl_type
		out[157] = 4; // sdl_nlen
		out[158] = 6; // sdl_alen
		std::memcpy(&out[160], "eth0", 4);
		std::memcpy(&out[164], mac.data(), 6);

		if (ip)
		{
			const usz base = out.size();
			out.resize(base + 20 + 3 * 16);
			net_put16(out, base, 20 + 3 * 16);
			out[base + 2] = 3;  // RTM_VERSION
			out[base + 3] = 12; // RTM_NEWADDR
			net_put32(out, base + 4, 0x04 | 0x20 | 0x80); // RTA_NETMASK | RTA_IFA | RTA_BRD, sockaddrs follow in this order
			net_put16(out, base + 12, 1); // ifindex of the IFINFO above

			const u32 sa[3] = {g_net_eth0_mask, ip, g_net_eth0_brd};

			for (usz i = 0; i < 3; i++)
			{
				const usz o = base + 20 + i * 16;
				out[o] = 16;     // sin_len
				out[o + 1] = 2;  // AF_INET
				std::memcpy(&out[o + 4], &sa[i], 4);
			}
		}

		return out;
	}
}

static error_code net_infoctl_link_events(s32 cmd, vm::ptr<void> arg)
{
	if (!arg)
	{
		return -SYS_NET_EINVAL;
	}

	// 32 byte block built by the user library: be64 @0 = queue id, be64 @8 = event data, be32 @20 = name pointer
	const u8* const blk = net_guest_buf(arg.addr(), 32, vm::page_readable);

	if (!blk)
	{
		return -SYS_NET_EFAULT;
	}

	const u32 name_addr = static_cast<u32>(*reinterpret_cast<const be_t<u64>*>(blk + 16));

	if (!net_ifname_is_wired(name_addr))
	{
		return CELL_OK; // eth1 (WLAN) and friends never get link events
	}

	sys_net.notice("sys_net_infoctl(%d): eth0 link events %s", cmd, cmd == 56 ? "unregistered" : "registered");

	if (cmd == 56)
	{
		g_net_eth0_evq = 0;
		return CELL_OK;
	}

	g_net_eth0_evdata = *reinterpret_cast<const be_t<u64>*>(blk + 8);
	g_net_eth0_evq = static_cast<u32>(*reinterpret_cast<const be_t<u64>*>(blk));

	// A real PHY reports "link up" a moment after the interface goes up. Report it right away: one event per
	// registration, the connect step of the firmware is blocked on it
	net_post_link_event();
	return CELL_OK;
}

error_code sys_net_control(ppu_thread& ppu, u32 arg1, s32 arg2, vm::ptr<void> arg3, s32 arg4)
{
	ppu.state += cpu_flag::wait;

	switch (static_cast<u32>(arg2))
	{
	case net_ctl_op_get_ether_link:
	{
		sys_net.trace("sys_net_control(GET_ETHER_LINK, ifname=*0x%x, buf=*0x%x, len=%d)", arg1, arg3, arg4);

		if (!arg3 || arg4 != 4)
		{
			return -SYS_NET_EINVAL;
		}

		const u32 mode = (net_ifname_is_wired(arg1) && net_link_is_up()) ? net_link_1000_full : 0;
		vm::static_ptr_cast<u32>(arg3)[0] = mode;
		return CELL_OK;
	}
	case net_ctl_op_set_ether_mode:
	{
		sys_net.trace("sys_net_control(SET_ETHER_MODE, ifname=*0x%x, buf=*0x%x, len=%d)", arg1, arg3, arg4);

		if (!arg3 || arg4 != 4)
		{
			return -SYS_NET_EINVAL;
		}

		g_net_eth0_mode = static_cast<u32>(vm::static_ptr_cast<u32>(arg3)[0]);
		return CELL_OK;
	}
	default: break;
	}

	// Other ops (0x8008xxxx multicast filter, 0x8101xxxx, 0x8104xxxx, ...) only need to succeed
	sys_net.todo("sys_net_control(0x%x, 0x%x, *0x%x, %d)", arg1, static_cast<u32>(arg2), arg3, arg4);
	return CELL_OK;
}

error_code sys_net_bnet_ioctl(ppu_thread& ppu, s32 arg1, u32 arg2, vm::ptr<void> arg3)
{
	ppu.state += cpu_flag::wait;

	switch (arg2)
	{
	case net_siocsifaddr:
	case net_siocsifbrdaddr:
	case net_siocsifnetmask:
	case net_siocdifaddr:
	case net_siocaifaddr:
	case net_siocgifaddr:
	case net_siocgifbrdaddr:
	case net_siocgifnetmask:
	{
		// struct ifreq { name[16]; sockaddr_in { len, family, port, addr @ +20 } }
		// struct ifaliasreq { name[16]; addr @ +16 (sockaddr_in); broadaddr @ +32; mask @ +48 }
		u8* const ifr = net_guest_buf(arg3.addr(), arg2 == net_siocaifaddr ? 0x40 : 0x20, vm::page_writable);

		if (!ifr)
		{
			return -SYS_NET_EFAULT;
		}

		if (!net_ifname_is_wired(arg3.addr()))
		{
			break; // lo0, eth1, ...
		}

		const auto sa_addr = [&](usz sockaddr_off) -> u32
		{
			u32 v;
			std::memcpy(&v, ifr + sockaddr_off + 4, 4);
			return v;
		};

		if (arg2 != net_siocgifaddr && arg2 != net_siocgifbrdaddr && arg2 != net_siocgifnetmask)
		{
			sys_net.notice("eth0 ioctl 0x%x: addr=%s mask=%s brd=%s", arg2, np::ip_to_string(arg2 == net_siocaifaddr || arg2 == net_siocsifaddr ? sa_addr(16) : g_net_eth0_ip.load()), np::ip_to_string(arg2 == net_siocaifaddr ? sa_addr(48) : arg2 == net_siocsifnetmask ? sa_addr(16) : g_net_eth0_mask.load()), np::ip_to_string(arg2 == net_siocaifaddr ? sa_addr(32) : arg2 == net_siocsifbrdaddr ? sa_addr(16) : g_net_eth0_brd.load()));
		}

		switch (arg2)
		{
		case net_siocsifaddr: g_net_eth0_ip = sa_addr(16); break;
		case net_siocsifbrdaddr: g_net_eth0_brd = sa_addr(16); break;
		case net_siocsifnetmask:
		{
			g_net_eth0_mask = sa_addr(16);
			net_post_ntm_bound_event();
			break;
		}
		case net_siocaifaddr:
		{
			g_net_eth0_ip = sa_addr(16);
			g_net_eth0_brd = sa_addr(32);
			g_net_eth0_mask = sa_addr(48);
			break;
		}
		case net_siocdifaddr:
		{
			g_net_eth0_ip = 0;
			g_net_eth0_brd = 0;
			g_net_eth0_mask = 0;
			break;
		}
		default:
		{
			const u32 v = arg2 == net_siocgifaddr ? g_net_eth0_ip.load() : arg2 == net_siocgifnetmask ? g_net_eth0_mask.load() : g_net_eth0_brd.load();

			if (!v)
			{
				return -SYS_NET_EADDRNOTAVAIL;
			}

			std::memset(ifr + 16, 0, 16);
			ifr[16] = 16; // sin_len
			ifr[17] = 2;  // AF_INET
			std::memcpy(ifr + 20, &v, 4);
			break;
		}
		}

		return CELL_OK;
	}
	case net_siocgifflags:
	case net_siocsifflags:
	case net_siocgiflladdr:
	{
		u8* const ifr = net_guest_buf(arg3.addr(), 0x20, vm::page_writable);

		if (!ifr)
		{
			return -SYS_NET_EFAULT;
		}

		if (!net_ifname_is_wired(arg3.addr()))
		{
			break; // eth1/lo0/...: keep returning success without touching the buffer
		}

		if (arg2 == net_siocgifflags)
		{
			const u16 f = g_net_eth0_flags;
			const u16 out = (f & net_iff_up) ? static_cast<u16>(f | net_iff_running) : static_cast<u16>(f & ~net_iff_running);
			ifr[16] = static_cast<u8>(out >> 8);
			ifr[17] = static_cast<u8>(out);
		}
		else if (arg2 == net_siocsifflags)
		{
			g_net_eth0_flags = static_cast<u16>(((ifr[16] << 8) | ifr[17]) & ~net_iff_running);
		}
		else
		{
			const auto& mac = g_fxo->get<named_thread<np::np_handler>>().get_ether_addr();
			ifr[16] = 20; // sa_len (not read by VSH)
			ifr[17] = 18; // AF_LINK (not read by VSH)
			std::memcpy(ifr + 18, mac.data(), 6);
		}

		return CELL_OK;
	}
	default: break;
	}

	sys_net.todo("sys_net_bnet_ioctl(%d, 0x%x, *0x%x)", arg1, arg2, arg3);
	return CELL_OK;
}

error_code sys_net_bnet_sysctl(ppu_thread& ppu, vm::cptr<s32> name, u32 namelen, vm::ptr<void> oldp, vm::ptr<u64> oldlenp, vm::cptr<void> newp, u32 newlen)
{
	ppu.state += cpu_flag::wait;

	if (!oldlenp)
	{
		sys_net.todo("sys_net_bnet_sysctl(name=*0x%x, namelen=%d, oldp=*0x%x, oldlenp=*0x%x, newp=*0x%x, newlen=0x%x)", name, namelen, oldp, oldlenp, newp, newlen);
		return CELL_OK;
	}

	// mib {CTL_NET = 4, PF_ROUTE = 17, 0, af, op, 0}: op 4 = NET_RT_IFLIST (getifaddrs, if_nametoindex), op 1 = NET_RT_DUMP
	if (name && namelen == 6 && name[0] == 4 && name[1] == 17 && name[4] == 4)
	{
		const std::vector<u8> list = net_build_iflist();

		// Two-step protocol: oldp == 0 asks for the size, the second call has a buffer of that size
		if (oldp)
		{
			if (*oldlenp < list.size())
			{
				*oldlenp = list.size();
				return -SYS_NET_ENOSPC;
			}

			u8* const dst = net_guest_buf(oldp.addr(), ::size32(list), vm::page_writable);

			if (!dst)
			{
				return -SYS_NET_EFAULT;
			}

			std::memcpy(dst, list.data(), list.size());
		}

		*oldlenp = list.size();
		return CELL_OK;
	}

	// Every other table (route/ARP dump, ...) is empty. VSH reads *oldlenp back and mallocs that many bytes.
	sys_net.todo("sys_net_bnet_sysctl(name=*0x%x, namelen=%d, oldp=*0x%x, oldlenp=*0x%x, newp=*0x%x, newlen=0x%x)", name, namelen, oldp, oldlenp, newp, newlen);
	*oldlenp = 0;
	return CELL_OK;
}

error_code sys_net_eurus_post_command(ppu_thread& ppu, s32 arg1, u32 arg2, u32 arg3)
{
	ppu.state += cpu_flag::wait;

	sys_net.todo("sys_net_eurus_post_command(%d, 0x%x, 0x%x)", arg1, arg2, arg3);
	return CELL_OK;
}
