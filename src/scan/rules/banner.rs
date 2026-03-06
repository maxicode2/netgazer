use regex::bytes::{RegexSet, RegexSetBuilder};

#[derive(Debug, Clone)]
pub struct BannerPatterns {
    names: Vec<String>,
    services: Vec<String>,
    set: RegexSet,
}
impl BannerPatterns {
    pub fn matches(&self, buf: &[u8]) -> Option<(&str, &str)> {
        self.set
            .matches(buf)
            .into_iter()
            .next()
            .map(|idx| (&*self.names[idx], &*self.services[idx]))
    }
}

pub struct BannerPatternsBuilder {
    names: Vec<String>,
    services: Vec<String>,
    patterns: Vec<String>,
}
impl BannerPatternsBuilder {
    pub fn new() -> BannerPatternsBuilder {
        BannerPatternsBuilder {
            names: Vec::new(),
            services: Vec::new(),
            patterns: Vec::new(),
        }
    }

    pub fn add(
        &mut self,
        name: impl Into<String>,
        service: impl Into<String>,
        pattern: impl Into<String>,
    ) {
        self.names.push(name.into());
        self.services.push(service.into());
        self.patterns.push(pattern.into());
    }

    pub fn build(self) -> anyhow::Result<BannerPatterns> {
        Ok(BannerPatterns {
            names: self.names,
            services: self.services,
            set: RegexSetBuilder::new(self.patterns)
                .unicode(false)
                .dot_matches_new_line(true)
                .build()?,
        })
    }
}
