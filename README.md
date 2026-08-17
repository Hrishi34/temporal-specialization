## Overview

Temporal specialization is a technique to reduce the attack surface of applications by identifying and filtering system calls that are only required during the application's initialization phase but are no longer needed during its execution (serving) phase. 

Our toolchain uses a whole-program static analysis approach built on LLVM and SVF to:
1. Generate precise call graphs using type-based and address-taken pruning.
2. Identify the boundary between the initialization and serving phases.
3. Extract the set of system calls required for each phase.
4. Compare the results with traditional library debloating techniques.

### Modern Toolchain Support
This repository has been upgraded to support **SVF 3.1** and **LLVM 16**. This upgrade enables the analysis of modern applications and libraries that require newer LLVM versions for compilation, extending the reach of temporal specialization beyond legacy codebases.

---

## 1. Setup

### Option A: Docker (Recommended)
The easiest way to run the analysis is using our prebuilt Docker container.

1. **Install Docker**:
   ```bash
   sudo apt install docker.io
   ```
2. **Run the Container**:
   Mount a local directory to store the results:
   ```bash
   docker run -d --name artifact-eval --volume /path/to/local/results:/results taptipalit/temporal-specialization-artifacts:1.0
   ```
3. **Execute Analysis**:
   ```bash
   docker exec -it artifact-eval ./run.sh <app_name>
   # Available apps: memcached.libevent, httpd.apr, nginx, lighttpd, redis-server, bind.libuv
   ```

### Option B: Local Installation (Legacy - LLVM 7)
If you prefer to run the original artifacts locally, follow these steps:

1. **Prerequisites**:
   - LLVM 7.0.0 and Clang (compiled from source).
   - Python 3.7+.
   - `ld.gold` linker with plugin support.

2. **Initialize Submodules**:
   ```bash
   git submodule update --init --recursive
   ```

3. **Build SVF**:
   ```bash
   cd SVF/
   ./build.sh
   export SVF_HOME=$(pwd)
   export PATH=$SVF_HOME/Release-build/bin:$PATH
   ```

### Option C: Local Installation (Modern - LLVM 16 & SVF 3.1)
To use the upgraded toolchain for newer applications:

1. **Prerequisites**:
   - LLVM 16.0.0.
   - CMake and Z3.

2. **Build SVF 3.1**:
   ```bash
   cd SVF-SVF-3.1/
   ./build.sh
   source setup.sh
   ```
   *Note: This will use the LLVM 16 objects provided in the directory.*

---

## 2. Compilation (Generating Bitcodes)

The analysis requires whole-program LLVM IR bitcodes (.bc). We provide pre-generated bitcodes in the `bitcodes/` directory. To generate them from source:

1. **Configure with LTO**:
   ```bash
   ./configure AR=llvm-ar CC=clang CXX=clang++ LD=/usr/bin/ld \
               CFLAGS="-flto -O0" LDFLAGS="-flto -Wl,-plugin-opt=save-temps"
   make
   ```
2. **Locate Bitcode**:
   Use the final IR generated: `<application>.0.5.precodegen.bc`.
3. **Link Libraries**:
   If the application uses external libraries (e.g., `libapr`), link them using `llvm-link`:
   ```bash
   llvm-link app.bc lib.bc -o app_linked.bc
   ```

---

## 3. Execution Pipeline

To run the analysis manually for an application (e.g., `nginx`):

1. **Extract Call Graph (Type-based pruning)**:
   ```bash
   wpa -print-fp -ander -dump-callgraph ./bitcodes/nginx.bc
   python3 convertSvfCfgToHumanReadable.py callgraph_final.dot > callgraphs/nginx.svf.type.cfg
   ```

2. **Extract Direct Calls**:
   ```bash
   spa -condition-cfg ./bitcodes/nginx.bc 2>&1 | tee callgraphs/nginx.svf.conditional.direct.calls.cfg
   ```

3. **Extract Function Pointer Allocations**:
   ```bash
   spa -simple ./bitcodes/nginx.bc 2>&1 | tee callgraphs/nginx.svf.function.pointer.allocations.wglobal.cfg
   ```

4. **Merge and Prune Call Graph**:
   ```bash
   python3 python-utils/graphCleaner.py --fpanalysis --funcname main \
       --output callgraphs/nginx.svf.new.type.fp.wglobal.cfg \
       --directgraphfile callgraphs/nginx.svf.conditional.direct.calls.cfg \
       --funcpointerfile callgraphs/nginx.svf.function.pointer.allocations.wglobal.cfg \
       -c callgraphs/nginx.svf.type.cfg
   ```

5. **Generate System Call Stats**:
   ```bash
   python3 createSyscallStats.py -c ./callgraphs/glibc.callgraph \
       --apptopropertymap app.to.properties.json \
       --binpath ./binaries --outputpath outputs/ \
       --apptolibmap app.to.lib.map.json --sensitivesyscalls sensitive.syscalls \
       --sensitivestatspath stats/sensitive.stats \
       --syscallreductionpath stats/syscallreduction.stats \
       --libdebloating --othercfgpath ./otherCfgs/ --cfgpath callgraphs --singleappname nginx
   ```

---

## 4. Results Interpretation

After execution, the following files are generated in the `stats/` and `outputs/` directories:

*   **`sensitive.stats`**: Statistics of sensitive system calls filtered (Table 3 in the paper).
    *   Format: `syscall-name;application;debloat-type;1|0`
    *   `0` means the syscall is successfully filtered.
*   **`syscall.count`**: Total syscall count reduction (Table 2 in the paper).
*   **`<app>.shellcode.payload.txt`**: Results of security evaluation against shellcodes (Table 5 in the paper).
*   **`<app>.rop.payload.txt`**: Results of security evaluation against ROP payloads.

---

## 5. Application Hardening

Once the filtered system call list is generated, the application can be hardened by installing SECCOMP filters at the transition point between the initialization and serving phases.

1.  **Identify Transition Point**: Find the function starting the serving phase (e.g., `ngx_worker_process_cycle` for Nginx).
2.  **Install Filters**: Use the `install_filter` utility to block identified system calls.
3.  **Prevent Manipulation**: Call `revoke_seccomp_manipulation` to lock the seccomp state.

For detailed manual instructions, see [SECCOMP.md](SECCOMP.md).

---

```
