// Lists every active output device and the audio sessions on it: process, state, session volume and mute.
// With "set <pid> <volume 0-1> <mute true|false>" it changes the volume of that one process's sessions only,
// and nothing else. Plays nothing. Used to check where Edge's narration goes and to raise only the narration window.
// Build: C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /out:sessions.exe sessions.cs
using System;
using System.Diagnostics;
using System.Runtime.InteropServices;

[ComImport, Guid("BCDE0395-E52F-467C-8E3D-C4579291692E")] class MMDeviceEnumeratorCo { }

[ComImport, Guid("A95664D2-9614-4F35-A746-DE8DB63617E6"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IMMDeviceEnumerator {
  int EnumAudioEndpoints(int dataFlow, int stateMask, out IMMDeviceCollection devices);
  int GetDefaultAudioEndpoint(int dataFlow, int role, out IMMDevice endpoint);
}
[ComImport, Guid("0BD7A1BE-7A1A-44DB-8397-CC5392387B5E"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IMMDeviceCollection { int GetCount(out uint count); int Item(uint index, out IMMDevice device); }
[ComImport, Guid("D666063F-1587-4E43-81F1-B948E807363F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IMMDevice {
  int Activate(ref Guid iid, int clsCtx, IntPtr activationParams, [MarshalAs(UnmanagedType.IUnknown)] out object iface);
  int OpenPropertyStore(int access, out IPropertyStore store);
  int GetId([MarshalAs(UnmanagedType.LPWStr)] out string id);
}
[ComImport, Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IPropertyStore { int GetCount(out uint c); int GetAt(uint i, out PropertyKey k); int GetValue(ref PropertyKey k, out PropVariant v); }
[StructLayout(LayoutKind.Sequential)] struct PropertyKey { public Guid fmtid; public int pid; }
[StructLayout(LayoutKind.Explicit)] struct PropVariant { [FieldOffset(0)] public short vt; [FieldOffset(8)] public IntPtr p; }

[ComImport, Guid("77AA99A0-1BD6-484F-8BC7-2C654C9A9B6F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IAudioSessionManager2 {
  int GetAudioSessionControl(IntPtr a, int b, out IntPtr c);
  int GetSimpleAudioVolume(IntPtr a, int b, out IntPtr c);
  int GetSessionEnumerator(out IAudioSessionEnumerator e);
}
[ComImport, Guid("E2F5BB11-0570-40CA-ACDD-3AA01277DEE8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IAudioSessionEnumerator { int GetCount(out int n); int GetSession(int i, out IAudioSessionControl2 s); }
[ComImport, Guid("bfb7ff88-7239-4fc9-8fa2-07c950be9c6d"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IAudioSessionControl2 {
  int GetState(out int state);
  int GetDisplayName([MarshalAs(UnmanagedType.LPWStr)] out string n);
  int SetDisplayName(string n, ref Guid g);
  int GetIconPath([MarshalAs(UnmanagedType.LPWStr)] out string p);
  int SetIconPath(string p, ref Guid g);
  int GetGroupingParam(out Guid g);
  int SetGroupingParam(ref Guid g, ref Guid c);
  int RegisterAudioSessionNotification(IntPtr n);
  int UnregisterAudioSessionNotification(IntPtr n);
  int GetSessionIdentifier([MarshalAs(UnmanagedType.LPWStr)] out string id);
  int GetSessionInstanceIdentifier([MarshalAs(UnmanagedType.LPWStr)] out string id);
  int GetProcessId(out uint pid);
}
[ComImport, Guid("87CE5498-68D6-44E5-9215-6DA47EF883D8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface ISimpleAudioVolume {
  int SetMasterVolume(float l, ref Guid g); int GetMasterVolume(out float l);
  int SetMute(bool m, ref Guid g); int GetMute(out bool m);
}

[ComImport, Guid("5CDF2C82-841E-4546-9722-0CF74078229A"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IAudioEndpointVolume {
  int RegisterControlChangeNotify(IntPtr n); int UnregisterControlChangeNotify(IntPtr n); int GetChannelCount(out uint c);
  int SetMasterVolumeLevel(float l, ref Guid g); int SetMasterVolumeLevelScalar(float l, ref Guid g);
  int GetMasterVolumeLevel(out float l); int GetMasterVolumeLevelScalar(out float l);
  int SetChannelVolumeLevel(uint c, float l, ref Guid g); int SetChannelVolumeLevelScalar(uint c, float l, ref Guid g);
  int GetChannelVolumeLevel(uint c, out float l); int GetChannelVolumeLevelScalar(uint c, out float l);
  int SetMute([MarshalAs(UnmanagedType.Bool)] bool m, ref Guid g); int GetMute([MarshalAs(UnmanagedType.Bool)] out bool m);
}

class Sessions {
  static string Name(IMMDevice d) {
    IPropertyStore ps; d.OpenPropertyStore(0, out ps);
    var key = new PropertyKey { fmtid = new Guid("a45c254e-df1c-4efd-8020-67d146a850e0"), pid = 14 }; // PKEY_Device_FriendlyName
    PropVariant v; ps.GetValue(ref key, out v);
    return Marshal.PtrToStringUni(v.p);
  }
  static int Main(string[] args) {
    bool set = args.Length == 4 && args[0] == "set";
    uint setPid = set ? uint.Parse(args[1]) : 0;
    float setVol = set ? float.Parse(args[2], System.Globalization.CultureInfo.InvariantCulture) : 0;
    bool setMute = set && args[3] == "true";
    var en = (IMMDeviceEnumerator)new MMDeviceEnumeratorCo();
    IMMDeviceCollection all; en.EnumAudioEndpoints(0, 1, out all); // render, active
    uint n; all.GetCount(out n);
    for (uint i = 0; i < n; i++) {
      IMMDevice d; all.Item(i, out d);
      var eiid = typeof(IAudioEndpointVolume).GUID; object eo; d.Activate(ref eiid, 23, IntPtr.Zero, out eo);
      float ev; bool em; ((IAudioEndpointVolume)eo).GetMasterVolumeLevelScalar(out ev); ((IAudioEndpointVolume)eo).GetMute(out em);
      Console.WriteLine("DEVICE " + Name(d) + "  (device volume=" + ev.ToString("0.00") + " muted=" + em + ")");
      var iid = typeof(IAudioSessionManager2).GUID; object o;
      d.Activate(ref iid, 23, IntPtr.Zero, out o);
      IAudioSessionEnumerator se; ((IAudioSessionManager2)o).GetSessionEnumerator(out se);
      int c; se.GetCount(out c);
      for (int k = 0; k < c; k++) {
        IAudioSessionControl2 s; se.GetSession(k, out s);
        int state; s.GetState(out state);
        uint pid; s.GetProcessId(out pid);
        string proc = "system";
        try { if (pid != 0) proc = Process.GetProcessById((int)pid).ProcessName; } catch { proc = "pid" + pid; }
        var vol = (ISimpleAudioVolume)s;
        if (set && pid == setPid) { var g = Guid.Empty; vol.SetMasterVolume(setVol, ref g); vol.SetMute(setMute, ref g); }
        float level; bool mute; vol.GetMasterVolume(out level); vol.GetMute(out mute);
        string[] st = { "inactive", "active", "expired" };
        Console.WriteLine("  SESSION " + proc + " pid=" + pid + " state=" + st[state] + " volume=" + level.ToString("0.00") + " muted=" + mute);
      }
    }
    return 0;
  }
}
