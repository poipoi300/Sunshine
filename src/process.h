/**
 * @file src/process.h
 * @brief Declarations for the startup and shutdown of the apps started by a streaming Session.
 */
#pragma once

#ifndef __kernel_entry
  /**
   * @def __kernel_entry
   * @brief Macro for kernel entry.
   */
  #define __kernel_entry
#endif

// standard includes
#include <mutex>
#include <optional>
#include <unordered_map>

// local includes
#include "config.h"
#include "platform/common.h"
#include "rtsp.h"
#include "src/compat/boost_process.h"
#include "utility.h"

/**
 * @def DEFAULT_APP_IMAGE_PATH
 * @brief Macro for DEFAULT APP IMAGE PATH.
 */
#define DEFAULT_APP_IMAGE_PATH SUNSHINE_ASSETS_DIR "/box.png"

namespace proc {
  /**
   * @brief Boost.Process pipe stream used for child-process I/O.
   */
  using file_t = util::safe_ptr_v2<FILE, int, &fclose>;

  /**
   * @brief Parsed command arguments used when launching a child process.
   */
  using cmd_t = config::prep_cmd_t;

  /**
   * pre_cmds -- guaranteed to be executed unless any of the commands fail.
   * detached -- commands detached from Sunshine
   * cmd -- Runs indefinitely until:
   *    No session is running and a different set of commands it to be executed
   *    Command exits
   * working_dir -- the process working directory. This is required for some games to run properly.
   * cmd_output --
   *    empty    -- The output of the commands are appended to the output of sunshine
   *    "null"   -- The output of the commands are discarded
   *    filename -- The output of the commands are appended to filename
   */
  struct ctx_t {
    std::vector<cmd_t> prep_cmds;  ///< Prep cmds.

    /**
     * Some applications, such as Steam, either exit quickly, or keep running indefinitely.
     *
     * Apps that launch normal child processes and terminate will be handled by the process
     * grouping logic (wait_all). However, apps that launch child processes indirectly or
     * into another process group (such as UWP apps) can only be handled by the auto-detach
     * heuristic which catches processes that exit 0 very quickly, but we won't have proper
     * process tracking for those.
     *
     * For cases where users just want to kick off a background process and never manage the
     * lifetime of that process, they can use detached commands for that.
     */
    std::vector<std::string> detached;

    std::string name;  ///< Human-readable name for this item.
    std::string cmd;  ///< Command line used to launch the application.
    std::string working_dir;  ///< Working dir.
    std::string output;  ///< Captured output from the launched process.
    std::string image_path;  ///< Image path.
    std::string id;  ///< Stable identifier for the configured application.
    bool elevated;  ///< Whether the process should be launched elevated.
    bool auto_detach;  ///< Whether the process should detach automatically.
    bool wait_all;  ///< Whether Sunshine waits for all child processes.
    std::chrono::seconds exit_timeout;  ///< Exit timeout.
  };

  /**
   * @brief Tracks launched child processes and terminates them during shutdown.
   *
   * @details The web UI, GameStream HTTPS, RTSP and stream threads all use the global instance. Two locks guard it:
   * - The lifecycle lock serializes `execute()` and `terminate()` and stays held while their commands run, so a
   *   terminate waits for a launch in progress and then undoes it, and undo commands run once.
   * - The state lock guards the fields the other methods read. It is held only for short reads and writes and is
   *   the innermost lock: callers may hold rtsp `_session_slots` (session join calls `running()`), and nothing else
   *   is acquired while it is held.
   *
   * The lifecycle lock is only waited for with no other lock held. `running()` merely tries it, because the
   * session watchdog must not wait on a prep or undo command.
   *
   * Moving a proc_t is not synchronized: it is only for setup and tests, while no other thread uses either object.
   */
  class proc_t {
  public:
    KITTY_DEFAULT_CONSTR_MOVE_THROW(proc_t)

    /**
     * @brief Construct a process manager.
     *
     * @param env Environment used when launching processes.
     * @param apps Application launch contexts.
     */
    proc_t(
      boost::process::v1::environment &&env,
      std::vector<ctx_t> &&apps
    ):
        _app_id(0),
        _env(std::move(env)),
        _apps(std::move(apps)) {
    }

    /**
     * @brief Launch the configured application process.
     *
     * @param app_id App ID.
     * @param launch_session Launch session.
     * @return Process exit code or launch error status.
     */
    int execute(int app_id, std::shared_ptr<rtsp_stream::launch_session_t> launch_session);

    /**
     * @brief Report the running application and clean up after one that exited.
     *
     * @details Never waits for a launch or terminate in progress. While one runs, an application whose processes a
     * terminate is still waiting to exit is reported, and one that has not started yet or whose undo commands are
     * running reports `0`; cleanup and child reaping are left for a later call.
     * @return `_app_id` if a process is running, otherwise returns `0`
     */
    int running();

    /**
     * @brief Report whether a terminate is in progress.
     *
     * @details True from the moment a terminate starts stopping the application, or a status query decides to clean up
     * an application that exited, until its undo commands have run and the display configuration has been reverted.
     * A launch let through meanwhile would have its display configuration reverted by that terminate.
     * @return `true` while a terminate is in progress.
     */
    bool terminating() const;

    ~proc_t();

    /**
     * @brief Copy the configured applications.
     *
     * @return Application list as configured when the copy was taken.
     */
    std::vector<ctx_t> get_apps_snapshot() const;
#ifdef SUNSHINE_TESTS
    /**
     * @brief Return the configured applications (unsynchronized, strictly for unit tests).
     *
     * @return Immutable application list owned by the process manager.
     */
    const std::vector<ctx_t> &get_apps() const {
      return _apps;
    }

    /**
     * @brief Return the configured applications (unsynchronized, strictly for unit tests).
     *
     * @return Mutable application list owned by the process manager.
     */
    std::vector<ctx_t> &get_apps() {
      return _apps;
    }
#endif
    /**
     * @brief Get app image.
     *
     * @param app_id App ID.
     * @return Validated image path for the requested application.
     */
    std::string get_app_image(int app_id);
    /**
     * @brief Get last run app name.
     *
     * @return Name of the most recently launched application.
     */
    std::string get_last_run_app_name();
    /**
     * @brief Terminate the launched application process.
     *
     * @details Waits for a launch or terminate in progress, including any prep or undo command it is running, then
     * stops the application and runs its undo commands. A prep command that never exits therefore also holds up
     * the caller.
     */
    void terminate();

    /**
     * @brief Update the cached app list and environment without disturbing running process state.
     *
     * This replaces only the application configuration data (_apps and _env) from a newly parsed
     * proc_t, preserving the current _app_id, _process, _process_group, and other fields that
     * track an in-flight streaming session.
     *
     * @param other The newly parsed proc_t whose apps and env will be moved into this instance.
     */
    void update_apps_and_env(proc_t &&other);

#ifdef SUNSHINE_TESTS
    /**
     * @brief Get the current process environment (strictly for unit tests).
     */
    const boost::process::v1::environment &get_env() const {
      return _env;
    }
#endif

  private:
    /**
     * @brief Mutex that stays with its object: moving the owner leaves both mutexes in place.
     */
    struct unmoved_mutex_t {
      std::mutex mutex;  ///< The wrapped mutex.

      /**
       * @brief Create an unlocked mutex.
       */
      unmoved_mutex_t() = default;

      /**
       * @brief Create a fresh unlocked mutex instead of moving one.
       */
      unmoved_mutex_t(unmoved_mutex_t &&) noexcept {
      }

      /**
       * @brief Keep this mutex instead of moving one.
       *
       * @return This mutex wrapper.
       */
      unmoved_mutex_t &operator=(unmoved_mutex_t &&) noexcept {
        return *this;
      }
    };

    /**
     * @brief Stop the application and run its undo commands.
     *
     * @details The caller holds the lifecycle lock and not the state lock.
     */
    void terminate_locked();

    unmoved_mutex_t _lifecycle_mutex;  ///< Serializes execute() and terminate(); never waited for under another lock.
    mutable unmoved_mutex_t _state_mutex;  ///< Innermost lock guarding the fields below that other threads read.

    int _app_id;

    boost::process::v1::environment _env;
    std::vector<ctx_t> _apps;
    ctx_t _app;
    std::chrono::steady_clock::time_point _app_launch_time;

    // If no command associated with _app_id, yet it's still running
    bool placebo {};

    bool _stopping {};  ///< Whether a terminate is waiting for the application's processes to exit.
    bool _terminating {};  ///< Whether a terminate is in progress, up to reverting the display configuration.

    boost::process::v1::child _process;
    boost::process::v1::group _process_group;
    std::optional<int> _reaped_exit_code;  ///< Native exit code of `_process` when the POSIX reaper, not Boost, waited for it.

    file_t _pipe;
    std::vector<cmd_t>::const_iterator _app_prep_it;
    std::vector<cmd_t>::const_iterator _app_prep_begin;
  };

  /**
   * @brief Calculate a stable id based on name and image data
   * @return Tuple of id calculated without index (for use if no collision) and one with.
   *
   * @param app_name App name.
   * @param app_image_path App image path.
   * @param index Zero-based index of the item being addressed.
   */
  std::tuple<std::string, std::string> calculate_app_id(const std::string &app_name, std::string app_image_path, int index);

  /**
   * @brief Prepare a configured command for execution.
   *
   * @param command Configured command line.
   * @return Command line with any package-specific launcher prefix applied.
   */
  std::string prepare_command(const std::string &command);

  bool check_valid_png(const std::filesystem::path &path);
  /**
   * @brief Validate app image path.
   *
   * @param app_image_path Candidate image path from the application configuration.
   * @return Existing PNG path, or the default application image when validation fails.
   */
  std::string validate_app_image_path(std::string app_image_path);
  /**
   * @brief Refresh cached platform state from the operating system.
   *
   * @param file_name File name.
   */
  void refresh(const std::string &file_name);
  /**
   * @brief Parse serialized text into the corresponding runtime representation.
   *
   * @param file_name File name.
   * @return Parsed value or parse status.
   */
  std::optional<proc::proc_t> parse(const std::string &file_name);

  /**
   * @brief Initialize proc functions
   * @return Unique pointer to `deinit_t` to manage cleanup
   */
  std::unique_ptr<platf::deinit_t> init();

  /**
   * @brief Terminates all child processes in a process group.
   * @param child_process The child process itself.
   * @param group The group of all children in the process tree.
   * @param exit_timeout The timeout to wait for the process group to gracefully exit.
   */
  void terminate_process_group(boost::process::v1::child &child_process, boost::process::v1::group &group, std::chrono::seconds exit_timeout);

  extern proc_t proc;
}  // namespace proc
