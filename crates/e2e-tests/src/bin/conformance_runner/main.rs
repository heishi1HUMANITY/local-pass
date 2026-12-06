use localpass_e2e_tests::scenario_exec::execute_trace;
use localpass_e2e_tests::trace::CanonicalTrace;
use std::io::Read;

fn main() {
    let mut input = String::new();
    if let Err(err) = std::io::stdin().read_to_string(&mut input) {
        eprintln!("failed to read trace JSON from stdin: {err}");
        std::process::exit(2);
    }

    let trace: CanonicalTrace = match serde_json::from_str(&input) {
        Ok(t) => t,
        Err(err) => {
            eprintln!("failed to parse CanonicalTrace JSON: {err}");
            std::process::exit(2);
        }
    };

    match execute_trace(&trace, None) {
        Ok(output) => match serde_json::to_string(&output) {
            Ok(json) => println!("{json}"),
            Err(err) => {
                eprintln!("failed to serialize RunnerOutput: {err}");
                std::process::exit(1);
            }
        },
        Err(err) => {
            eprintln!("scenario execution error: {err}");
            std::process::exit(1);
        }
    }
}
