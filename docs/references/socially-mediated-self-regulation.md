# Socially Mediated Self-Regulation

This note owns the external evidence behind Breaker's social-checkpoint thesis.
Breaker uses a quota to trigger a decision by a trusted person, creating an
opportunity to explain the work, exchange ideas, and bring human judgment into a
closed human-agent loop. The studies below support components of that mechanism
at different distances from coding-agent use.

## Product mechanism

Breaker combines four elements:

1. The user chooses a quota and trusted partners in advance.
2. Exhausting the quota blocks automatic continuation.
3. Continuing requires a signed decision from the partner being asked.
4. A signed reason and the surrounding conversation can turn that decision into
   a checkpoint on the creative work itself.

The implementation guarantees human authorization. The quality of the
conversation remains a social practice supported by the workflow.

## Closest implemented precedent: Lock n' LoL

Minsam Ko, Seungwoo Choi, Koji Yatani, and Uichin Lee, “Lock n' LoL:
Group-based Limiting Assistance App to Mitigate Smartphone Distractions in Group
Activities,” *Proceedings of the 2016 CHI Conference on Human Factors in
Computing Systems* (2016), 998–1010.
[DOI](https://doi.org/10.1145/2858036.2858568)

- **Design:** After two iterative pilot studies, the researchers ran a 25-day
  field deployment at a Korean university. The app registered 976 users, 873
  tried group limiting, and 379 completed the exit survey.
- **Mechanism:** Group members limited smartphone use together. Each hour
  included a cumulative five-minute temporary-use allowance; after it ran out,
  a user had to obtain explicit permission from another member.
- **Evidence:** Participants accumulated 10,365 hours of limiting. Survey and
  qualitative responses associated group limiting with attention, coordination,
  connectedness, and better social interaction. The paper reports that
  participants requested permission from other members only 3.1% of the time.
- **Relevance:** This is the closest precedent for Breaker's bounded allowance
  followed by another person's decision. It makes limiting a shared social
  activity.
- **Boundary:** The deployment was self-selected, campaign-supported, and lacked
  a control group. It studied smartphone use during group activities, so it
  establishes neither the effect of delegated permission by itself nor transfer
  to coding-agent sessions.

## Comparative social evidence: NUGU

Minsam Ko et al., “NUGU: A Group-based Intervention App for Improving
Self-Regulation of Limiting Smartphone Use,” *Proceedings of the 18th ACM
Conference on Computer Supported Cooperative Work & Social Computing* (2015),
1235–1245. [DOI](https://doi.org/10.1145/2675133.2675244)

- **Design:** A three-week quasi-experiment involved 62 participants: 35 used
  NUGU in eight existing groups of three to six people, while 27 used the
  non-social NUGU-Alone version. Existing relationships made random assignment
  infeasible.
- **Mechanism:** NUGU added shared limiting information, social learning,
  ranking, and competition to self-monitoring, goal setting, and app lockout. It
  did not delegate continuation decisions to another person.
- **Evidence:** Mean daily use in NUGU-Group fell from 234 to 177 minutes, while
  NUGU-Alone changed from 243 to 232 minutes. Daily app executions fell from 234
  to 181 in the group condition and remained approximately unchanged in the
  individual condition. Interviews linked motivation to interaction with close
  friends and family.
- **Relevance:** The comparison suggests that social support can change a
  limiting intervention beyond what self-monitoring and lockout achieve alone.
- **Boundary:** Group membership was confounded with the intervention, the study
  was short, and participants came mainly from one Korean university. It supports
  the plausibility of social mediation, not the specific effect of partner
  authorization.

## Theoretical lens: supportive accountability

David C. Mohr, Pim Cuijpers, and Kenneth Lehman, “Supportive Accountability: A
Model for Providing Human Support to Enhance Adherence to eHealth
Interventions,” *Journal of Medical Internet Research* 13, no. 1 (2011), e30.
[Full text](https://www.jmir.org/2011/1/E30)

- **Design:** This is a theoretical synthesis of organizational psychology,
  motivation theory, and computer-mediated communication research. Its
  components were proposed as testable hypotheses, not evaluated together in an
  intervention.
- **Mechanism:** Human support is expected to improve adherence when the coach is
  perceived as trustworthy, benevolent, and legitimate; expectations are clear
  and jointly determined; accountability focuses on process; and the relationship
  provides reciprocal benefit without implied threats.
- **Relevance:** The model gives Breaker a useful standard for partner
  relationships: users select people they trust, define the boundary in advance,
  and ask for help with a concrete process decision.
- **Boundary:** The model addresses adherence to eHealth interventions and often
  assumes coach expertise. A friend or teammate authorizing agent turns is a
  related but distinct relationship.

## FOMO as a contrast, not the core mechanism

Giulia Fioravanti et al., “Fear of Missing Out and Social Networking Sites Use
and Abuse: A Meta-analysis,” *Computers in Human Behavior* 122 (2021), 106839.
[DOI](https://doi.org/10.1016/j.chb.2021.106839)

- **Design:** The meta-analysis combined 33 independent samples with 21,473
  participants.
- **Evidence:** Fear of missing out was positively associated with both social
  networking site use and problematic use. Age, sex, and geographic area did not
  moderate those associations.
- **Relevance:** FOMO describes a pull toward a network of other people's
  activities and responses. Breaker focuses on a different design problem: a
  productive human-agent session can continue through immediate output and
  visible progress without introducing another person.
- **Boundary:** The evidence is correlational. A networked service does not
  guarantee meaningful social connection, and a human-agent session does not
  inevitably displace human relationships.

## Human-agent social displacement as a design hypothesis

Cathy Mengying Fang et al., “How AI and Human Behaviors Shape Psychosocial
Effects of Extended Chatbot Use: A Longitudinal Randomized Controlled Study,”
preprint (2025). [arXiv](https://arxiv.org/abs/2503.17473)

- **Design:** A four-week, preregistered experiment randomized 981 participants
  across three ChatGPT interaction modes and three conversation types, producing
  more than 300,000 messages.
- **Evidence:** The randomized mode and topic conditions did not significantly
  change loneliness or real-world socialization. Across conditions, greater
  voluntarily chosen daily use correlated with higher loneliness, emotional
  dependence, and problematic use, and with lower real-world socialization.
- **Relevance:** The association makes social displacement a reasonable question
  for systems that support extended human-agent interaction.
- **Boundary:** Daily duration was observed rather than randomized, so the study
  does not establish that longer use caused the outcomes. It studied general
  ChatGPT conversation, including social and emotional use, rather than coding
  agents or creative checkpoints.

Breaker therefore presents social displacement as a design hypothesis. Its
effect on human contact, session duration, well-being, or creative outcomes
requires direct evaluation with coding-agent users and their chosen partners.

## Secondary evidence for quota design

Ruru Hoong, “Self Control and Smartphone Use: An Experimental Study of Soft
Commitment Devices,” *European Economic Review* 140 (2021), 103924.
[DOI](https://doi.org/10.1016/j.euroecorev.2021.103924)

- **Design:** A six-week randomized encouragement intervention involved 629 US
  Facebook users aged 18–34.
- **Evidence:** Participants who adopted voluntary iOS limits reduced smartphone
  and Facebook use, with effects concentrated among people already using more
  than they preferred.
- **Relevance:** The study supports an opt-in quota chosen before the moment of
  temptation.
- **Boundary:** It evaluates individual commitment, not human authorization or
  social exchange.

Jaejeung Kim, Hayoung Jung, Minsam Ko, and Uichin Lee, “GoalKeeper: Exploring
Interaction Lockout Mechanisms for Regulating Smartphone Use,” *Proceedings of
the ACM on Interactive, Mobile, Wearable and Ubiquitous Technologies* 3, no. 1
(2019), Article 16. [DOI](https://doi.org/10.1145/3314403)

- **Design:** A four-week field experiment involved 36 participants using
  warning and lockout mechanisms of different intensity.
- **Evidence:** Restrictive mechanisms reduced use more effectively than
  warnings, while pressure and frustration varied across contexts.
- **Relevance:** The study supports a real boundary with enough flexibility to
  remain usable; Breaker expresses that flexibility through bounded grants.
- **Boundary:** GoalKeeper does not evaluate a social checkpoint.

## Evidence scope

The literature supports Breaker's mechanism at the level of related components:
social support can strengthen a limiting intervention, delegated permission has
been deployed in a smartphone setting, and extended chatbot use raises questions
about real-world socialization. Breaker's effects on coding-agent use, human
contact, creative work, software outcomes, and well-being remain open empirical
questions.
