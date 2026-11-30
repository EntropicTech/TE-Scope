use std::borrow::Cow;

pub fn gpu_model(name: &str) -> Cow<'_, str> {
    if name.starts_with("Windows adapter ") {
        return "GPU model unavailable".into();
    }
    let name = name.trim();
    if name.contains("(TM)") || name.contains("(R)") || name.contains(['™', '®']) {
        return name
            .replace("(TM)", "")
            .replace("(R)", "")
            .replace(['™', '®'], "")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .into();
    }
    name.into()
}

pub fn cpu_number((group, processor): (u32, u32)) -> u64 {
    // Give each Windows group its own block of display numbers.
    u64::from(group) * 64 + u64::from(processor)
}

pub fn cpu_label(id: (u32, u32)) -> String {
    format!("CPU {}", cpu_number(id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardware_labels_keep_the_model_and_give_each_cpu_a_distinct_number() {
        assert_eq!(gpu_model("AMD Radeon(TM) Graphics"), "AMD Radeon Graphics");
        assert_eq!(
            gpu_model("AMD Radeon™ RX 7900 XTX"),
            "AMD Radeon RX 7900 XTX"
        );
        assert_eq!(
            gpu_model("Intel(R) Arc(TM) A770 Graphics"),
            "Intel Arc A770 Graphics"
        );
        assert_eq!(
            gpu_model("Windows adapter 00000000:00001234"),
            "GPU model unavailable"
        );
        assert_eq!(cpu_label((0, 3)), "CPU 3");
        assert_eq!(cpu_label((1, 3)), "CPU 67");
    }
}
