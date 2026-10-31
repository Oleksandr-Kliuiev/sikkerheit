using System;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

// Own inspection/sampler child only. No discovery or termination of the agent or unrelated processes.
public static class OptiplexRunningObserverV1
{
    public sealed class Capture { public byte[] bytes; public long total; }
    public sealed class Outcome
    {
        public int pid, exitCode; public bool timedOut, ownedChildKilled, exited, pipeCompleted;
        public string stdout, stderrSha256; public long stdoutBytes, stderrBytes; public bool overflow;
    }
    private static async Task<Capture> Read(Stream stream)
    {
        using(var memory=new MemoryStream())
        {
            byte[] buffer=new byte[4096];long total=0;int count;
            while((count=await stream.ReadAsync(buffer,0,buffer.Length))>0)
            {int keep=Math.Min(count,Math.Max(0,65536-(int)memory.Length));if(keep>0)memory.Write(buffer,0,keep);total+=count;}
            Array.Clear(buffer,0,buffer.Length);return new Capture{bytes=memory.ToArray(),total=total};
        }
    }
    public static Outcome Run(string executable,string arguments,string root,int seconds,string input)
    {
        if(seconds!=30 && seconds!=14520)throw new InvalidOperationException("observer_child_bound_invalid");
        if(input==null || Encoding.UTF8.GetByteCount(input)>8192)throw new InvalidOperationException("observer_input_bound");
        var start=new ProcessStartInfo(executable,arguments){WorkingDirectory=root,UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true};
        foreach(string name in new string[]{"SIKKERHEIT_ENROLLMENT_KEY","DOTNET_STARTUP_HOOKS","DOTNET_ADDITIONAL_DEPS","DOTNET_SHARED_STORE","CORECLR_ENABLE_PROFILING","CORECLR_PROFILER","COR_ENABLE_PROFILING","COR_PROFILER"})start.EnvironmentVariables.Remove(name);
        var output=new Outcome();
        using(var process=Process.Start(start))
        {
            try
            {
                output.pid=process.Id;var stdout=Read(process.StandardOutput.BaseStream);var stderr=Read(process.StandardError.BaseStream);
                process.StandardInput.Write(input);process.StandardInput.Close();
                output.timedOut=!process.WaitForExit(seconds*1000);
                if(output.timedOut && !process.HasExited){process.Kill();output.ownedChildKilled=true;process.WaitForExit(5000);}
                output.exited=process.HasExited;if(output.exited)output.exitCode=process.ExitCode;
                output.pipeCompleted=stdout.Wait(2000) && stderr.Wait(2000);
                if(output.pipeCompleted)
                {
                    var a=stdout.Result;var b=stderr.Result;output.stdoutBytes=a.total;output.stderrBytes=b.total;
                    output.overflow=a.total>65536 || b.total>65536;output.stdout=new UTF8Encoding(false,true).GetString(a.bytes);
                    using(var hash=SHA256.Create())output.stderrSha256=BitConverter.ToString(hash.ComputeHash(b.bytes)).Replace("-","").ToLowerInvariant();
                }
            }
            finally{if(!process.HasExited){process.Kill();output.ownedChildKilled=true;process.WaitForExit(5000);}}
        }
        return output;
    }
}
