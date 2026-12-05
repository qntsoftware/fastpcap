// fastpcap - Python bindings (pybind11). The GIL is released while parsing.
#include <pybind11/numpy.h>
#include <pybind11/pybind11.h>

#include <limits>

#include "analyze.hpp"

namespace py = pybind11;
using namespace fastpcap;

#ifndef FASTPCAP_VERSION
#define FASTPCAP_VERSION "0.1.1"
#endif

static const char* const L7_NAME[] = {"none", "dns", "http", "tls", "dhcp", "ssh", "ntp", "quic", "arp", "http2"};

// Move a std::vector into a NumPy array without copying; the vector lives as long as the array.
template <class T>
static py::array to_np(std::vector<T>&& v, size_t cols = 0) {
    auto* heap = new std::vector<T>(std::move(v));
    py::capsule owner(heap, [](void* p) { delete static_cast<std::vector<T>*>(p); });
    std::vector<py::ssize_t> shape, strides;
    if (cols == 0) {
        shape = {py::ssize_t(heap->size())};
        strides = {py::ssize_t(sizeof(T))};
    } else {
        shape = {py::ssize_t(heap->size() / cols), py::ssize_t(cols)};
        strides = {py::ssize_t(cols * sizeof(T)), py::ssize_t(sizeof(T))};
    }
    return py::array(py::dtype::of<T>(), shape, strides, heap->data(), owner);
}

static py::list to_list(const std::vector<std::string>& v) {
    py::list l(v.size());
    for (size_t i = 0; i < v.size(); i++) {
        PyObject* o = PyUnicode_DecodeUTF8(v[i].data(), static_cast<Py_ssize_t>(v[i].size()), "replace");
        if (!o) throw py::error_already_set();
        PyList_SET_ITEM(l.ptr(), i, o);  // steals the reference
    }
    return l;
}

static py::dict stats_dict(const OnlineStats& s) {
    py::dict d;
    d["count"] = s.n;
    d["mean"] = s.mean;
    d["std"] = s.stddev();
    d["min"] = s.min_or0();
    d["max"] = s.max_or0();
    d["skew"] = s.skewness();
    d["kurtosis"] = s.kurtosis();
    d["cv"] = s.cv();
    return d;
}

static py::list talkers_list(const std::vector<Talker>& v) {
    py::list l;
    for (auto& t : v) {
        py::dict d;
        d["ip"] = ip_to_string(t.addr.b, t.ver);
        d["packets"] = t.pkts;
        d["bytes"] = t.bytes;
        l.append(d);
    }
    return l;
}

static py::dict summary_dict(const Summary& s) {
    py::dict d;
    d["packets"] = s.packets;
    d["bytes"] = s.bytes;
    d["undecoded"] = s.undecoded;
    d["first_ts"] = double(s.first_ts_ns) / 1e9;
    d["last_ts"] = double(s.last_ts_ns) / 1e9;
    d["duration"] = s.duration_s();
    d["ipv4"] = s.ipv4;
    d["ipv6"] = s.ipv6;
    d["arp"] = s.arp;
    d["vlan"] = s.vlan;
    d["fragments"] = s.fragments;
    d["defragmented"] = s.defragmented;
    d["tunnels"] = s.tunnels;
    d["tcp_streams"] = s.tcp_streams;
    d["ip_checksum_bad"] = s.ip_csum_bad;
    d["l4_checksum_bad"] = s.l4_csum_bad;
    d["out_of_order_timestamps"] = s.out_of_order_ts;
    py::dict pc;
    for (auto& kv : s.proto_counts) pc[py::int_(int(kv.first))] = kv.second;
    d["proto_counts"] = pc;
    py::dict l7;
    for (int i = 1; i < 10; i++)
        if (s.l7_counts[i]) l7[L7_NAME[i]] = s.l7_counts[i];
    d["l7_counts"] = l7;
    d["packet_size"] = stats_dict(s.size);
    d["interarrival"] = stats_dict(s.iat);
    d["src_entropy"] = s.src_entropy;
    d["dst_entropy"] = s.dst_entropy;
    d["dport_entropy"] = s.dport_entropy;
    d["unique_src"] = s.unique_src;
    d["unique_dst"] = s.unique_dst;
    d["top_src"] = talkers_list(s.top_src);
    d["top_dst"] = talkers_list(s.top_dst);
    py::list ports;
    for (auto& p : s.top_ports) {
        py::dict e;
        e["proto"] = int(p.proto);
        e["port"] = int(p.port);
        e["count"] = p.count;
        ports.append(e);
    }
    d["top_ports"] = ports;
    return d;
}

static py::dict meta_dict(const FileInfo& i) {
    py::dict d;
    d["format"] = i.format;
    d["linktype"] = i.linktype;
    d["snaplen"] = i.snaplen;
    d["records"] = i.records;
    d["truncated"] = i.truncated;
    d["malformed"] = i.malformed;
    d["big_endian"] = i.big_endian;
    d["skipped_blocks"] = i.skipped_blocks;
    return d;
}

static py::dict packets_dict(PacketColumns&& c) {
    py::dict d;
    d["ts_ns"] = to_np(std::move(c.ts_ns));
    d["wirelen"] = to_np(std::move(c.wirelen));
    d["caplen"] = to_np(std::move(c.caplen));
    d["ethertype"] = to_np(std::move(c.ethertype));
    d["vlan"] = to_np(std::move(c.vlan));
    d["ip_ver"] = to_np(std::move(c.ip_ver));
    d["proto"] = to_np(std::move(c.proto));
    d["ttl"] = to_np(std::move(c.ttl));
    d["tos"] = to_np(std::move(c.tos));
    d["ip_id"] = to_np(std::move(c.ip_id));
    d["src"] = to_np(std::move(c.src), 16);
    d["dst"] = to_np(std::move(c.dst), 16);
    d["sport"] = to_np(std::move(c.sport));
    d["dport"] = to_np(std::move(c.dport));
    d["tcp_flags"] = to_np(std::move(c.tcp_flags));
    d["seq"] = to_np(std::move(c.seq));
    d["ack"] = to_np(std::move(c.ack));
    d["window"] = to_np(std::move(c.window));
    d["tcp_mss"] = to_np(std::move(c.tcp_mss));
    d["tcp_wscale"] = to_np(std::move(c.tcp_ws));
    d["payload_len"] = to_np(std::move(c.payload_len));
    d["frag"] = to_np(std::move(c.frag));
    d["ip_csum"] = to_np(std::move(c.ip_csum));
    d["l4_csum"] = to_np(std::move(c.l4_csum));
    d["icmp_type"] = to_np(std::move(c.icmp_type));
    d["icmp_code"] = to_np(std::move(c.icmp_code));
    d["l7"] = to_np(std::move(c.l7));
    d["app_code"] = to_np(std::move(c.app_code));
    d["tunnel"] = to_np(std::move(c.tunnel));
    d["tunnel_id"] = to_np(std::move(c.tunnel_id));
    d["info"] = to_list(c.info);
    d["extra"] = to_list(c.extra);
    return d;
}

static py::dict flows_dict(std::vector<Flow>& fl) {
    const size_t n = fl.size();
    std::vector<uint8_t> src, dst, proto, ip_ver, l7, flags_or, ttl, wscale;
    std::vector<uint16_t> sport, dport, window, mss;
    std::vector<uint32_t> app_code, syn, synack, fin, rst, psh, urg, retrans;
    std::vector<uint64_t> start_ns, end_ns, fp, bp, fb, bb, fpl, bpl;
    std::vector<double> dur, smean, sstd, smin, smax, sskew, skurt, imean, istd, icv, imin, imax, jit, period, pps,
        bps, ent, rtt;
    std::vector<std::string> info, extra;
    src.reserve(n * 16);
    dst.reserve(n * 16);
    const double NaN = std::numeric_limits<double>::quiet_NaN();
    for (const Flow& f : fl) {
        src.insert(src.end(), f.a.b, f.a.b + 16);
        dst.insert(dst.end(), f.b.b, f.b.b + 16);
        sport.push_back(f.pa);
        dport.push_back(f.pb);
        proto.push_back(f.proto);
        ip_ver.push_back(f.ip_ver);
        l7.push_back(f.l7);
        app_code.push_back(f.app_code);
        start_ns.push_back(f.t0);
        end_ns.push_back(f.t1);
        double d = f.duration_s();
        dur.push_back(d);
        fp.push_back(f.pkts[0]);
        bp.push_back(f.pkts[1]);
        fb.push_back(f.bytes[0]);
        bb.push_back(f.bytes[1]);
        fpl.push_back(f.payload[0]);
        bpl.push_back(f.payload[1]);
        smean.push_back(f.size.mean);
        sstd.push_back(f.size.stddev());
        smin.push_back(f.size.min_or0());
        smax.push_back(f.size.max_or0());
        sskew.push_back(f.size.skewness());
        skurt.push_back(f.size.kurtosis());
        imean.push_back(f.iat.mean);
        istd.push_back(f.iat.stddev());
        icv.push_back(f.iat.cv());
        imin.push_back(f.iat.min_or0());
        imax.push_back(f.iat.max_or0());
        jit.push_back(f.jitter);
        // Periodicity score in (0,1]: 1 = perfectly regular inter-arrival times (beaconing), ~0 = bursty.
        period.push_back(f.iat.n >= 3 ? 1.0 / (1.0 + f.iat.cv()) : 0.0);
        double tp = double(f.pkts[0] + f.pkts[1]), tb = double(f.bytes[0] + f.bytes[1]);
        pps.push_back(d > 0 ? tp / d : 0.0);
        bps.push_back(d > 0 ? tb * 8.0 / d : 0.0);
        ent.push_back(f.entropy());
        syn.push_back(f.syn);
        synack.push_back(f.synack);
        fin.push_back(f.fin);
        rst.push_back(f.rst);
        psh.push_back(f.psh);
        urg.push_back(f.urg);
        flags_or.push_back(f.flags_or);
        retrans.push_back(f.retrans);
        rtt.push_back(f.rtt_ns >= 0 ? double(f.rtt_ns) / 1e9 : NaN);
        ttl.push_back(f.first_ttl);
        window.push_back(f.first_window);
        mss.push_back(f.mss);
        wscale.push_back(f.ws);
        info.push_back(f.info);
        extra.push_back(f.extra);
    }
    py::dict o;
    o["src"] = to_np(std::move(src), 16);
    o["dst"] = to_np(std::move(dst), 16);
    o["sport"] = to_np(std::move(sport));
    o["dport"] = to_np(std::move(dport));
    o["proto"] = to_np(std::move(proto));
    o["ip_ver"] = to_np(std::move(ip_ver));
    o["l7"] = to_np(std::move(l7));
    o["app_code"] = to_np(std::move(app_code));
    o["start_ns"] = to_np(std::move(start_ns));
    o["end_ns"] = to_np(std::move(end_ns));
    o["duration"] = to_np(std::move(dur));
    o["fwd_packets"] = to_np(std::move(fp));
    o["bwd_packets"] = to_np(std::move(bp));
    o["fwd_bytes"] = to_np(std::move(fb));
    o["bwd_bytes"] = to_np(std::move(bb));
    o["fwd_payload"] = to_np(std::move(fpl));
    o["bwd_payload"] = to_np(std::move(bpl));
    o["size_mean"] = to_np(std::move(smean));
    o["size_std"] = to_np(std::move(sstd));
    o["size_min"] = to_np(std::move(smin));
    o["size_max"] = to_np(std::move(smax));
    o["size_skew"] = to_np(std::move(sskew));
    o["size_kurtosis"] = to_np(std::move(skurt));
    o["iat_mean"] = to_np(std::move(imean));
    o["iat_std"] = to_np(std::move(istd));
    o["iat_cv"] = to_np(std::move(icv));
    o["iat_min"] = to_np(std::move(imin));
    o["iat_max"] = to_np(std::move(imax));
    o["jitter"] = to_np(std::move(jit));
    o["periodicity"] = to_np(std::move(period));
    o["pps"] = to_np(std::move(pps));
    o["bps"] = to_np(std::move(bps));
    o["payload_entropy"] = to_np(std::move(ent));
    o["syn"] = to_np(std::move(syn));
    o["synack"] = to_np(std::move(synack));
    o["fin"] = to_np(std::move(fin));
    o["rst"] = to_np(std::move(rst));
    o["psh"] = to_np(std::move(psh));
    o["urg"] = to_np(std::move(urg));
    o["tcp_flags_or"] = to_np(std::move(flags_or));
    o["retransmissions"] = to_np(std::move(retrans));
    o["rtt"] = to_np(std::move(rtt));
    o["ttl"] = to_np(std::move(ttl));
    o["window"] = to_np(std::move(window));
    o["mss"] = to_np(std::move(mss));
    o["wscale"] = to_np(std::move(wscale));
    o["info"] = to_list(info);
    o["extra"] = to_list(extra);
    return o;
}

static py::list streams_list(const std::vector<TcpStream>& st) {
    py::list out;
    for (const TcpStream& s : st) {
        py::dict d;
        d["src"] = ip_to_string(s.client.b, s.ip_ver);
        d["dst"] = ip_to_string(s.server.b, s.ip_ver);
        d["sport"] = int(s.sport);
        d["dport"] = int(s.dport);
        d["ip_ver"] = int(s.ip_ver);
        d["l7"] = s.l7 < 10 ? L7_NAME[s.l7] : "none";
        d["app_code"] = s.app_code;
        d["info"] = s.info;
        d["extra"] = s.extra;
        d["client_data"] = py::bytes(reinterpret_cast<const char*>(s.dir[0].data.data()), s.dir[0].data.size());
        d["server_data"] = py::bytes(reinterpret_cast<const char*>(s.dir[1].data.data()), s.dir[1].data.size());
        d["truncated"] = s.dir[0].truncated || s.dir[1].truncated;
        d["gaps"] = int(s.dir[0].gaps + s.dir[1].gaps);
        out.append(d);
    }
    return out;
}

static py::dict result_dict(Result&& r, const Options& o) {
    py::dict out;
    out["meta"] = meta_dict(r.info);
    out["summary"] = summary_dict(r.summary);
    if (o.packets) out["packets"] = packets_dict(std::move(r.pk));
    if (o.flows) out["flows"] = flows_dict(r.flows);
    if (o.streams) out["streams"] = streams_list(r.streams);
    return out;
}

static Options make_options(bool packets, bool flows, bool l7, bool verify, bool entropy, uint64_t max_packets,
                            double flow_timeout, bool streams, size_t max_stream_bytes,
                            const std::string& keylog, const std::string& keylog_text) {
    Options o;
    o.packets = packets;
    o.flows = flows;
    o.l7 = l7;
    o.verify_checksums = verify;
    o.entropy = entropy;
    o.max_packets = max_packets;
    o.flow_timeout_s = flow_timeout;
    o.streams = streams;
    o.max_stream_bytes = max_stream_bytes;
    o.keylog_path = keylog;
    o.keylog_text = keylog_text;
    return o;
}

static py::dict analyze_file_py(const std::string& path, bool packets, bool flows, bool l7, bool verify, bool entropy,
                                uint64_t max_packets, double flow_timeout, bool streams, size_t max_stream_bytes,
                                const std::string& keylog, const std::string& keylog_text) {
    Options o = make_options(packets, flows, l7, verify, entropy, max_packets, flow_timeout, streams, max_stream_bytes,
                             keylog, keylog_text);
    Result r;
    {
        MappedFile mf(path);
        py::gil_scoped_release release;
        analyze(mf.span(), o, r);
    }
    return result_dict(std::move(r), o);
}

static py::dict analyze_bytes_py(py::buffer buf, bool packets, bool flows, bool l7, bool verify, bool entropy,
                                 uint64_t max_packets, double flow_timeout, bool streams, size_t max_stream_bytes,
                                 const std::string& keylog, const std::string& keylog_text) {
    Options o = make_options(packets, flows, l7, verify, entropy, max_packets, flow_timeout, streams, max_stream_bytes,
                             keylog, keylog_text);
    py::buffer_info info = buf.request();
    if (info.ndim != 1 || info.strides[0] != info.itemsize) throw py::value_error("buffer must be contiguous");
    Span sp{static_cast<const uint8_t*>(info.ptr), size_t(info.size) * size_t(info.itemsize)};
    Result r;
    {
        py::gil_scoped_release release;
        analyze(sp, o, r);
    }
    return result_dict(std::move(r), o);
}

using U8Array = py::array_t<uint8_t, py::array::c_style | py::array::forcecast>;

static py::list ips_to_str(U8Array addrs, U8Array vers) {
    if (addrs.ndim() != 2 || addrs.shape(1) != 16) throw py::value_error("addrs must have shape (n, 16)");
    if (vers.ndim() != 1 || vers.shape(0) != addrs.shape(0)) throw py::value_error("vers must have shape (n,)");
    const py::ssize_t n = addrs.shape(0);
    py::list out(static_cast<size_t>(n));
    auto a = addrs.unchecked<2>();
    auto v = vers.unchecked<1>();
    uint8_t row[16];
    for (py::ssize_t i = 0; i < n; i++) {
        for (int j = 0; j < 16; j++) row[j] = a(i, j);
        std::string s = ip_to_string(row, v(i));
        PyObject* o = PyUnicode_DecodeUTF8(s.data(), static_cast<Py_ssize_t>(s.size()), "replace");
        if (!o) throw py::error_already_set();
        PyList_SET_ITEM(out.ptr(), i, o);
    }
    return out;
}

PYBIND11_MODULE(_core, m) {
    m.doc() = "fastpcap C++ core";
    m.attr("__version__") = FASTPCAP_VERSION;
    py::list names;
    for (int i = 0; i < 10; i++) names.append(py::str(L7_NAME[i]));
    m.attr("L7_NAMES") = py::tuple(names);

    m.def("analyze_file", &analyze_file_py, py::arg("path"), py::kw_only(), py::arg("packets") = true,
          py::arg("flows") = true, py::arg("l7") = true, py::arg("verify_checksums") = false,
          py::arg("entropy") = true, py::arg("max_packets") = 0, py::arg("flow_timeout") = 0.0,
          py::arg("streams") = true, py::arg("max_stream_bytes") = 4 * 1024 * 1024,
          py::arg("keylog") = "", py::arg("keylog_text") = "");
    m.def("analyze_bytes", &analyze_bytes_py, py::arg("data"), py::kw_only(), py::arg("packets") = true,
          py::arg("flows") = true, py::arg("l7") = true, py::arg("verify_checksums") = false,
          py::arg("entropy") = true, py::arg("max_packets") = 0, py::arg("flow_timeout") = 0.0,
          py::arg("streams") = true, py::arg("max_stream_bytes") = 4 * 1024 * 1024,
          py::arg("keylog") = "", py::arg("keylog_text") = "");
    m.def("ips_to_str", &ips_to_str, py::arg("addrs"), py::arg("ip_ver"));
    m.def("entropy", [](py::buffer b) {
        py::buffer_info i = b.request();
        return byte_entropy(static_cast<const uint8_t*>(i.ptr), size_t(i.size) * size_t(i.itemsize));
    });
    m.def("checksum16", [](py::buffer b) {
        py::buffer_info i = b.request();
        return int(csum_fold(csum_acc(static_cast<const uint8_t*>(i.ptr), size_t(i.size) * size_t(i.itemsize))));
    });
}
